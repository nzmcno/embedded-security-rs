# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check
cargo run --example analyze_uplink
cd fuzz && cargo +nightly fuzz run analyze -- -max_total_time=600
```

## Hardware validation plan

- No radio code here. On ESP32-S3: build for `xtensa-esp32s3-none-elf`, feed
  PHYPayloads received from an external SX126x module or a gateway feed over
  UART/Wi-Fi, measure stack use of `Analyzer::analyze` and
  `size_of::<Analyzer<64, 32, 8>>()`.
- Compare decoded fields with an independent decoder on synthetic messages
  (manually; do not copy code).

## Authored tests

- Unit tests: reader, error display, identifier redaction, MHDR/FCtrl bits,
  FPort classes, minimal/short data messages, rejoin lengths, MAC command table
  (all CIDs × directions, lengths, unknown/truncated/proprietary), FCnt
  classification incl. 16-bit rollover and gap, DevNonce window wrap, eviction,
  zero capacities, findings/command list capacity.
- `tests/messages.rs`: synthetic uplink fields, every prefix, join-request and
  join-accept lengths, every finding code end to end, 1.1 FOpts handling and
  NFCntDown/AFCntDown separation.
- `tests/never_panics.rs`: proptest "never panics" and boundedness.
- `fuzz/fuzz_targets/analyze.rs`: parser, MAC command iterator, analyzer.
