# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example audit_descriptors
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features   # MSRV
cd fuzz && cargo +nightly fuzz run audit_descriptors -- -max_total_time=300
```

## Hardware validation plan

- Build for `xtensa-esp32s3-none-elf` and measure stack use of
  `audit_configuration::<16>` (estimate ~200 B + sink).
- On an ESP32-S3 board whose USB-OTG port is wired for host role (board-
  specific; verify connector, VBUS power and the host driver in use), read
  descriptors from an authorized test device and compare the audit output
  with the same bytes audited on a host build.
- USB Serial/JTAG is a separate peripheral and is not relevant to this crate.

## Authored tests

- Unit tests: `src/descriptor.rs` (iterator, type codes, views), `src/views.rs`
  (field decoding, truncation at every length), `src/rules.rs` (packet size,
  interval, MPS0 and BCD boundaries), `src/class.rs`, `src/policy.rs`,
  `src/finding.rs` (sink capacity, ordering, Display), `src/audit.rs`.
- Integration tests: `tests/device.rs`, `tests/configuration.rs`,
  `tests/policy.rs` with commented synthetic fixtures in `tests/fixtures/mod.rs`.
- Property tests: `tests/never_panics.rs` (iterator progress bound, audits on
  arbitrary bytes and on random bodies behind a valid header).
- Fuzz target: `fuzz/fuzz_targets/audit_descriptors.rs`.
