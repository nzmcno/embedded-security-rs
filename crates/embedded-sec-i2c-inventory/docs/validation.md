# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features          # mock_scan and the example are skipped (required-features)
cargo test --features embedded-hal --test mock_scan
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features embedded-hal --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --features embedded-hal --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 build --no-default-features --features embedded-hal   # library MSRV only
cargo run --example allowlist_scan --features embedded-hal
```

Note: `proptest` 1.12 declares `rust-version = "1.88"`; host tests need a
newer toolchain than the library MSRV (1.81).

## Hardware validation plan

1. Board with known parts on a bench bus the tester owns (e.g. a synthetic
   setup with one temperature sensor and one IMU on an ESP32-S3 I2C
   controller via esp-hal's blocking `I2c` driver). Record board, pins,
   pull-up values and bus speed.
2. Check whether the HAL supports zero-length writes on that controller
   (ESP32-S3 support is unverified); otherwise use `OneByteRead` on parts
   documented as read-safe.
3. Allowlist scan of the expected addresses; compare with the BOM; inject an
   absent address and confirm `responded == false`.
4. Observe how the HAL reports a missing device (`NoAcknowledge(Address)` vs
   `Unknown` vs another kind) and record it.
5. Fault behaviour: disconnect SDA pull-up or hold SDA low (bench only) and
   confirm the scan stops with `Error::Bus` and does not hang (timeout is the
   HAL's responsibility).
6. Measure `size_of::<Inventory<32>>()` against the README estimate.

## Authored tests

- Unit: `error` (Display), `address` (ranges, every reserved class per
  UM10204 §3.1.12, 112 non-reserved count, `new_device`, Display, ordering),
  `record` (IdBytes length 0/1/4/5, hex Debug, identification status incl.
  length mismatch), `inventory` (insert/refresh/change/stale with counters,
  reserved rejection, 10-bit acceptance, capacity 0/3, ordering, removal,
  identification on missing record), `probe` (NACK-source mapping, presence
  semantics, allowlist validation incl. reserved/duplicate/too long, sweep
  targets 0x08..=0x77).
- Mock hardware (`tests/mock_scan.rs`, embedded-hal-mock 0.11): allowlist
  zero-length write and one-byte read, reserved/duplicate allowlist with zero
  bus traffic, single probe of a reserved address, budget stop, bus fault
  stop with retained results, arbitration loss, NACK Unknown/Data mapping,
  full sweep of exactly 112 ordered transactions recording responders only,
  zero-budget sweep, disappearance of a known device, capacity exhaustion.
- Property (`tests/properties.rs`): address validation never panics and
  matches reserved rules; arbitrary `record_presence` sequences keep order,
  time and counter invariants.
