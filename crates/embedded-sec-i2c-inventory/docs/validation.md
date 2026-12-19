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

## Static review (independent)

- Reviewer: reviewer-06. Date: 2026-12-19. Method: reading only; nothing was
  compiled or executed (Validation stays NOT_RUN).
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`,
  README, docs, notices; borrow flow, const fn bodies, `[None; N]` (valid
  because `DeviceRecord: Copy`), derives needed by tests, public-API-only
  integration tests, hand-recomputed counters (insert/refresh/change/stale),
  sweep order and counts (112 targets, 111 absent), budget and capacity cases.
- embedded-hal 1.0.0 (`src/i2c.rs` on docs.rs): `Error::kind(&self) ->
  ErrorKind`; `ErrorKind` (`#[non_exhaustive]`: `Bus`, `ArbitrationLoss`,
  `NoAcknowledge(NoAcknowledgeSource)`, `Overrun`, `Other`; Copy/Eq/Hash);
  `NoAcknowledgeSource` (`Address`, `Data`, `Unknown`; not non-exhaustive);
  `impl Error for ErrorKind`; `ErrorType { type Error: Error }`;
  `SevenBitAddress = u8`; `Operation::{Read(&mut [u8]), Write(&[u8])}`;
  `I2c<A = SevenBitAddress>` with required `transaction` and provided
  `read`/`write`/`write_read`. All uses match.
- embedded-hal-mock 0.11.1 (`src/eh1/i2c.rs`, `src/common.rs`):
  `Mock = Generic<Transaction>`, `Generic::new(IntoIterator<Item = &T>)`,
  `done(&mut self)` (drop without `done()` panics), `Transaction::write(u8,
  Vec<u8>)`, `::read(u8, Vec<u8>)`, `.with_error(ErrorKind)`, `ErrorType::Error
  = ErrorKind`; mock `write`/`read` are overridden (no transaction_start/end
  needed); `read` asserts buffer length == response length (tests use 1-byte
  responses for the 1-byte probe buffer). Features: `eh1 = ["dep:eh1",
  "dep:embedded-hal-nb"]`, default includes `eh0`, so `default-features =
  false, features = ["eh1"]` is correct. All uses match.
- Fixes: none required.
- Open issues: none blocking. `ErrorKind`/`NoAcknowledgeSource` are part of
  the public `classify` signature, so an `embedded-hal` major bump is a
  breaking change of this crate (expected for an adapter).
