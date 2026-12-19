# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example report
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
```

## Hardware validation plan

Pure data library; no peripherals. On ESP32-S3: measure `size_of::<Finding>()` and
`FindingSet<16>` stack/static footprint, and JSON export throughput into a UART-backed
`fmt::Write`. Confirm `const fn FindingCode::new` evaluates at compile time on the
Xtensa toolchain.

## Authored tests

- Unit tests in every module (`src/*.rs`): code charset/length boundaries (0, 1, 23, 24, 25),
  const construction, ordering; text capacity boundaries incl. multi-byte; redaction for each
  mode, Secret downgrade, missing pseudonym; evidence range overflow; evidence capacity;
  dedup/merge maxima and dropped evidence; set capacity 0/1/2; counts, max severity,
  deterministic sort; JSON escaping vectors (quote, backslash, `\b \f \n \r \t`, `\u0000`,
  `\u0001`, `\u000b`, `\u001f`, U+007F passthrough, non-ASCII passthrough); `SliceWriter`
  bounds; finding/set JSON parsed back with `serde_json`.
- `tests/public_api.rs`: end-to-end report under three policies (secret never leaks), dedup,
  rejection counters, redaction matrix, proptest: arbitrary strings round-trip through
  `write_json_string` + `serde_json`, finding JSON always parses, code validation never panics.
