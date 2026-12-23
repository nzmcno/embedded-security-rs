# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo tree -e normal
cargo build --target thumbv7em-none-eabihf
cargo build --target riscv32imc-unknown-none-elf
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_mcuboot
cd fuzz && cargo +nightly fuzz run inspect_mcuboot -- -max_total_time=600
```

## Cross-checks against imgtool

Use `imgtool` v2.5.0, a dummy application and test keys.

1. `imgtool sign` without key: expect `HASH_ONLY`.
2. With `--key` for each key type, with and without `-s`: compare records with `imgtool dumpinfo`.
3. `--pad`, `--confirm`, `--max-align` 8, 16 and 32, `-R 0`: compare the trailer.
4. `--encrypt` with each key type and 128 and 256 bits: compare the lengths. With `--clear`: expect
   `ENCRYPTED_NOT_CHECKED`.
5. `--dependencies`, `--custom-tlv`, `--vid`, `--cid`, `--compression`, `--pure`.
6. `-e big`: expect `BIG_ENDIAN_IMAGE`.

## Hardware validation plan

ESP32-S3 with the Espressif port of MCUboot, own test keys: dump both slots after flashing, after a
test update, after confirming, after a reset without confirming, and after cutting the power during a swap.
Compare `next_boot` with the bootloader log. Repeat with flash encryption and expect `UNKNOWN_CONTENT` for a raw
dump.

## Authored tests

- Unit (`src/`): bounds of reads; header layout, magic values, flags; all 65536 record types; lengths; layout
  errors at the 32-bit and slot limits; trailer offsets for each alignment and mode; magic and flag values;
  list capacity.
- `tests/image.rs`: signed, unsigned and hash-only images, counter, dependency, key order, pure signatures,
  encryption, compression, flags, damaged framing, area border, other contents, data around the image.
- `tests/trailer.rs`: every row of the decision table, interrupted swap, swap using offset, alignment 32,
  erased value 0, possible keys, swap status, overlap, sizes that disagree.
- `tests/robustness.rs`: cut at every byte, no record contents in any output, property tests.
- `fuzz/fuzz_targets/inspect_mcuboot.rs`.

Hashes and signatures in the tests are constant bytes. That fits, because the crate does not check them.

## Static review (independent)

None yet.
