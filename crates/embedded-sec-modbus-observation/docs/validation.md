# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example observe_tcp
cd fuzz && cargo +nightly fuzz run modbus_frames -- -max_total_time=600
```

Also check: `cargo +1.81 check --no-default-features` (MSRV), and `size_of::<Observer<16, 32>>()`
against the README estimate.

## Hardware validation plan

No hardware is needed for the library. A later ESP32-S3 integration would feed frames from a
UART (RS-485 transceiver with direction control, receive-only) or from a TCP mirror port. Measure
stack use of `observe_*` (a `Findings` value is returned by value) and per-frame time at 115200
baud RTU and at TCP line rate.

## Authored tests

- `src/*` unit tests: CRC catalogue check value and residue, function/exception code round trips over all 256
  values, PDU bounds, MBAP length 0/1/2/254/255, RTU length 0..3/4/256/257, single-bit CRC
  error detection, request quantity boundaries (0/1/max/max+1) for FC 1, 3, 4, 15, 16, 23,
  address overflow, coil values, byte-count mismatches, response echo and byte-count pairing,
  finding container capacity, policy set operations, observer pairing/timeouts/duplicates/zero
  capacity.
- `tests/observe_tcp.rs`, `tests/observe_rtu.rs`: end-to-end scenarios through the public API.
- `tests/proptest_no_panic.rs`: arbitrary bytes for every parser and the observer, CRC residue,
  well-formed frames always parse.
- `fuzz/fuzz_targets/modbus_frames.rs`: parsers, validators and observer on arbitrary input.
