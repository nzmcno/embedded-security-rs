# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example inspect_report_descriptor
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features   # MSRV
cd fuzz && cargo +nightly fuzz run inspect_descriptor -- -max_total_time=300
```

Before relying on the known-answer test, re-check `tests/fixtures/mod.rs::BOOT_KEYBOARD`
byte-for-byte against HID 1.11 Appendix E.6 (and the Appendix B.1 layout).

## Hardware validation plan

- Build for `xtensa-esp32s3-none-elf`, measure stack of `inspect::<8, 4, 16>`
  (estimate ~300 B + summary + sink).
- With an ESP32-S3 in USB host role (board-specific wiring/VBUS to be
  verified), fetch the report descriptor of an authorized test keyboard and
  mouse and compare results with a host build on the same bytes.

## Authored tests

- Unit tests: `src/item.rs` (prefix decoding, size code 3, sign extension,
  reserved tags, truncation, long items), `src/usage.rs`, `src/report.rs`,
  `src/finding.rs`, `src/inspect.rs` (Push/Pop restore, overflowed push
  matching, logical maximum interpretation), `src/error.rs`.
- Integration tests: `tests/inspect.rs` — known answers for the HID 1.11
  boot keyboard, a synthetic mouse and a synthetic multi-report descriptor
  (hand-derived bit totals in comments), plus every finding kind, boundary
  thresholds and capacity exhaustion (including zero capacities).
- Property tests: `tests/never_panics.rs`.
- Fuzz target: `fuzz/fuzz_targets/inspect_descriptor.rs`.
