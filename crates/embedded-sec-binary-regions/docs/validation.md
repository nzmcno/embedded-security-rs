# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example validate_image
cd fuzz && cargo +nightly fuzz run regions -- -max_total_time=300
```

## Hardware validation plan

Pure logic; no peripherals. On an ESP32-S3: run the fill-run scanner over
flash reads of a synthetic, deliberately erased partition in 4 KiB chunks and
compare against a host scan of the same dump; measure stack use of
`validate_regions` with 256 regions; confirm `slice` returns `None` for
offsets above `u32::MAX` (32-bit `usize`).

## Authored tests

- Unit: `error.rs` (Display), `label.rs` (charset, max len, const), `region.rs`
  (u64 edges, containment, overlap/adjacency, intersection, alignment incl.
  `u32::MAX`, slicing), `validate.rs` (clean layout, OOB+gap, overlap pairs,
  unsorted/misaligned/empty, unsorted gap sweep, clamping, u64 edges,
  truncation, max_regions, Display), `map.rs` (sorted insert, overlap/empty
  rejection, adjacency, boundary lookup, near u64::MAX, remove/clear,
  zero capacity), `runs.rs` (min length, start/end runs, chunk boundaries,
  sink overflow, base offset, u64 overflow).
- Integration (`tests/regions.rs`): end-to-end layout check, large offsets,
  chunked dump with base address; proptest: chunking independence vs naive
  reference, gaps vs coverage bitmap, arbitrary u64 inputs never panic and map
  invariants hold.
- Fuzz: `fuzz/fuzz_targets/regions.rs`.
