# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo build --target thumbv7em-none-eabihf
cargo build --target riscv32imc-unknown-none-elf
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_otadata
cd fuzz && cargo +nightly fuzz run inspect_otadata -- -max_total_time=600
```

## Cross-checks against ESP-IDF tooling (synthetic data only)

1. `ota_select_crc(s)` equals `binascii.crc32(struct.pack('<I', s), 0xFFFFFFFF)` for random `s`.
2. `otatool.py read_otadata` shows the same sequences and CRCs for a synthetic partition.
3. Compile `bootloader_common_loader.c`'s selection functions on the host and compare them
   with `active_entry` on random entries.

## Hardware validation plan

On an ESP32-S3 with a factory app and two OTA slots, rollback enabled and disabled: write
synthetic otadata (each state, corrupt CRC, sequence 0, both erased), reset, and compare the
bootloader log (slot, "marked PENDING_VERIFY") and the otadata read back with `predict_boot`.

## Authored tests

- Unit (`src/`): CRC check value, hand-derived values for sequences 0 to 4, chaining; state
  round trip; field offsets, every entry condition, CRC scope; active entry rules and tails;
  slot arithmetic edges; default app table; layout counting, gaps, duplicates; list bounds.
- `tests/parse.rs`: lengths 0, 31, 32, 4095, 4096, 4097, 4127, 4128, 8191, 8192, 8193; both
  sectors, tail boundaries, every state, sequence edges.
- `tests/boot.rs`: predictions traced by hand through `bootloader_utility.c`.
- `tests/assess.rs`: exact findings for representative partitions; every finding code.
- `tests/robustness.rs`: no panic on arbitrary bytes, agreement with an independent model of
  the active entry, prediction invariants, arbitrary layouts, slot arithmetic in `u64`.
- `fuzz/fuzz_targets/inspect_otadata.rs`.
