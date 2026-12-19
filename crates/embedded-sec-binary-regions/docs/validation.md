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

## Static review (independent)

- Reviewer: reviewer-13. Date: 2026-12-19. Method: reading only. Nothing was compiled or executed, so Validation stays NOT_RUN.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`. Specifically:
  - Every `u64` → `usize` conversion (`slice_range`) uses `usize::try_from` and is followed by `checked_add`. `FillRunScanner::feed` uses `u64::try_from(chunk.len())` and a checked position add, and leaves its state unchanged on overflow. `Region::new` rejects `offset + len > u64::MAX`, so the `saturating_*` calls in `end`/`last`/`intersection` never saturate. The remaining `as` casts are lossless widenings (`u32` → `u64`, needed in `const fn`) or the documented `len <= 16` narrowing in `Label::new`.
  - `const fn` bodies valid at 1.81: element assignment into local arrays, built-in slice indexing, `checked_*`, `is_ascii_alphanumeric`, and struct update of `Copy` values with no drop glue.
  - Derives that the tests and containing types need (`Region`/`Label`/`RegionKind`/`Finding` are `Copy + PartialEq + Debug + Hash`). Integration tests use only the public API. They build `#[non_exhaustive]` enum variants and set fields on the `#[non_exhaustive]` `ValidationPolicy`, both of which are allowed.
  - Test expectations were worked out again by hand: lib.rs doc-test (2 findings), OOB+gap, overlap pairs, unsorted/misaligned/empty, the unsorted gap sweep, clamping, the `u64::MAX` edges (incl. `2^64-1 = (2^32-1)(2^32+1)`), truncation (6 pairs), `RegionMap` insert/remove/rotate sequences, every fill-run chunking case and the base-offset overflow case. The gap-sweep bound proof (at most `2n + 1` iterations) also checks out.
- Fixes made: none. No definite errors found.
- Open issues: (1) `Label` declares its field as `[u8; Label::MAX_LEN]`, i.e. it uses its own inherent associated const in a field type. This is believed to compile on stable (no query cycle), but it is unverified. If a compiler rejects it, move the constant to a module-level `const`. (2) Clippy `manual_range_contains` may or may not fire on `Region::contains_offset`, which is a `const fn`, so `RangeInclusive::contains` is not an option there. Lint only.

## Follow-up (followup-03)

Validation: NOT_RUN. Static edit only; nothing was compiled or executed.

- Resolved open issue (1) above (reviewer-13): `src/label.rs` declares a
  private `const LABEL_MAX_LEN: usize = 16` and uses it for the `bytes` field
  type, `Label::EMPTY` and the `Label::new` buffer. `Label::MAX_LEN` is kept as
  a public alias (`= LABEL_MAX_LEN`). New unit test
  `max_len_alias_matches_module_const`.
- Open issue (2) (Clippy `manual_range_contains`, lint only) is unchanged.
- Run later: `cargo test --lib label` and the commands listed above.
