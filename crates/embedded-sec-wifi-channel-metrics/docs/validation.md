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
cargo run --example channel_survey
cargo +1.81 check --no-default-features   # MSRV check of the library only
```

Note: the dev-dependency `proptest 1.12` declares rust-version 1.88, so tests
need a newer host toolchain than the library MSRV.

## Hardware validation plan

- Feed real ESP32-S3 scan results (from `esp-radio`/`esp-wifi` scan callbacks,
  in an authorized environment) into `ChannelMetrics` in firmware; measure
  `size_of::<ChannelMetrics<14, 8>>()`, stack use of `record`/`quietest`, and
  cycles for `variance_centi` (128-bit arithmetic is software-emulated on Xtensa).
- Compare `quietest` recommendations with an independent survey tool on the
  same site to calibrate whether the heuristic is useful.

## Authored tests

- Unit tests in every module (`src/*.rs`): channel validation boundaries and
  centre frequencies; overlap table, channel 14, symmetry; hand-derived
  statistics (2 and 3 samples), rounding, extreme values, saturation, integer
  square root; histogram edge validation and boundaries; window expiry, slot
  reuse, future events, extreme timestamps; tracker insertion order,
  capacity 0 / exhaustion, clear, congestion arithmetic, ranking tie-breaks,
  infinite candidate iterator truncation.
- `tests/api.rs`: public-API survey scenario with hand-derived expectations,
  windowed ranking, multi-band isolation, error types and `Display`.
- `tests/properties.rs` (proptest): no panics for arbitrary channels,
  observations, timestamps and window lengths; overlap symmetry/bounds;
  mean within [min, max]; sorted iteration; histogram total = observations.
- No fuzz target: the crate parses no byte input.

## Static review (independent)

- Reviewer: reviewer-01. Date: 2026-12-19. Method: reading only; nothing was
  compiled, run or tested. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`,
  `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`. Compile-level reading for
  imports, paths, integer widths, borrows (disjoint field borrows in
  `ChannelMetrics::record`/`insert_at`), derives needed by tests and
  containing types (`ChannelEntry`, `ChannelMetrics` over `[Option<_>; N]`),
  const-generic use, APIs vs MSRV 1.81 (`div_ceil` 1.73, `is_some_and` 1.70,
  `abs_diff` 1.60, `array::from_fn` 1.63, let-else 1.65, `core::error::Error`
  1.81), integration tests using only the public API, doc-test blocks
  (`ignore`). Panic review: no input-reachable indexing, all counters
  saturating/checked. Recomputed by hand: 2/3-sample variance and std dev,
  mean rounding, window expiry, all congestion and ranking expectations in
  `src/tracker.rs` and `tests/api.rs`, survey variance 267 and SNR mean 4800,
  channel counts 14/28/60, centre frequencies.
- Fixes made: none (no definite error found).
- Open issues: none blocking. Clippy pedantic lints (e.g.
  `iter_without_into_iter`) may fire under `-D warnings` only if pedantic
  lints are enabled; not checked further.
