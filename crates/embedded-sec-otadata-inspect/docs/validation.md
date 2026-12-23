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

## Static review (independent)

- Reviewer: reviewer-31. Date: 2026-12-23. Static reading only; nothing compiled or run.
  Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`,
  THIRD_PARTY_NOTICES, CHANGELOG and the specification.
- Compared with ESP-IDF v6.1.1 sources: `bootloader_utility.c` (partition table loading,
  selection, `index_to_partition`, load order, `set_actual_ota_seq`),
  `bootloader_common_loader.c`, `flash_partitions.c` (duplicates are not rejected),
  `esp_ota_ops.c` (writers, state changes, app count), `otatool.py`, `esp_rom_crc.h`,
  `Kconfig.app_rollback`, `ota.rst`. Layout handling and state semantics are consistent.
- Recomputed by hand: all 32 CRC register steps and the values for sequences 0 to 4, fixture
  bytes, slot arithmetic edges, and the expected finding list of every test in
  `tests/assess.rs` and prediction in `tests/boot.rs`.
- `FindingList`: 6 per entry and 9 global findings give an upper bound of 21, below the
  capacity of 24. Overflow would be visible through `dropped()`.
- Compile risks: array rest pattern in a `const fn` (`u8` elements are `Copy`), const methods
  coerced to `fn` pointers, and `prop_oneof!` with mixed strategies (macro and
  `TupleUnion` read in the proptest 1.12.0 source) are all accepted by reading.
- Definite compile errors found: none. Corrections, documentation only:
  - `src/state.rs`: `VALID` is also written by the bootloader itself, without confirmation.
  - `src/boot.rs`: condition and time of `initial_rewrite`; `ota_slot()` and the prediction do
    not know whether the slot has a partition. README limitation adjusted.
  - `src/layout.rs`: when `partition_for_target` returns `None`; test for a lone `ota_5` added.
  - `tests/assess.rs`: comment called an OTA app count above 16 impossible.
- Open:
  - An erased partition with a layout whose only OTA app is unreachable (for example `ota_5`
    alone) is predicted as `FirstOta`; only `OTA_COUNT_MISMATCH` hints that nothing boots.
  - With all 16 OTA slots and a test app, `esp_ota_get_app_partition_count` runs into its own
    assertion (subtype 0x20 follows `ota_15`); `contiguous_ota_count` returns 16.
  - Anti-rollback builds and ESP-IDF releases other than v6.1.1 were not compared.
