# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example normalize_lines
cd fuzz && cargo +nightly fuzz run normalize_and_export
```

## Hardware validation plan

Build for `xtensa-esp32s3-none-elf`, feed captured-on-device (synthetic) ESP-IDF lines
from UART into `parse_esp_idf`/`normalize`, measure stack usage of `normalize` +
`write_json_line` with a fixed-size `fmt::Write` buffer, and confirm no heap use.

## Authored tests

- Unit tests in every module (`src/*.rs`): RFC 5424 §6.5 examples 1–4, PRI/VERSION/
  header/SD error cases, SD/line limits, escapes, RFC 3339 known values (hand-derived
  Unix seconds), leap-day rules, RFC 3164 heuristics, ESP-IDF colour/tag/timestamp forms,
  logfmt grammar, export escaping/UTF-8 replacement/redaction/truncation/writer errors.
- `tests/integration.rs`: public-API end-to-end cases, redaction, log forging, limits,
  Debug redaction.
- `tests/proptest_never_panics.rs`: never-panic over arbitrary bytes, export single-line
  and control-free invariant, logfmt generation round trip, RFC 3339 vs `days_from_civil`.
- `fuzz/fuzz_targets/normalize_and_export.rs`: all parsers + export with a checking sink.
