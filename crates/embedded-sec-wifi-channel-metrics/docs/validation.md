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
