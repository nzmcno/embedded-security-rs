# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example guarded_login
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run decode_record -- -max_total_time=300
```

`Permit` has a `compile_fail` doc test. Check once by hand that it fails for the missing `Clone` and for no other
reason. Check also that `Throttle<0>` and `Throttle<9>` do not build; the assertion only fires when code is
generated, not with `cargo check`.

## Hardware validation plan

The logic needs no peripherals. The storage closure does:

- On ESP32-S3 measure `size_of::<Throttle<4>>()`, the time of `begin`, and the time of a sector erase and write.
- Cut the supply at random points of the attempt with a switched power supply, several thousand times, and compare
  the number of checks the device made with the stored count. The count must never be smaller.
- Reset by watchdog, by brown-out and out of deep sleep during a wait; the full delay must run again.
- Confirm that the uptime source is monotonic over sleep modes.

## Authored tests

- `src/error.rs`: messages; which decode errors count as an interrupted write.
- `src/policy.rs`: presets pass their own validation; large steps; thresholds.
- `src/clock.rs`: optional wall clock.
- `src/record.rs`: CRC check value, fixed layout, intact but unusable records, slot choice; property tests for the
  round trip and for arbitrary content with a valid checksum.
- `src/throttle.rs`: counter saturation, wrapping attempt numbers, permit of a larger throttle.
- `tests/policy.rs`: every validation limit; delays; guess counts derived by hand in comments.
- `tests/state_machine.rs`: delays to the millisecond, lockouts, reset, total limit, permits, buckets, accounts that
  share a bucket, global policy, both recoveries, reboots, wall clock, uptime backwards and at the end of its range.
- `tests/power_cut.rs`: a cut after every number of written bytes, cuts at changing points, lost success, failing
  storage, ignored write, cut during a reset, single slot, rollback with a monotonic counter.
- `tests/encoding.rs`: every byte changed to every other value, erased, zeroed and foreign content, lengths,
  number of buckets.
- `tests/properties.rs`: agreement with a log-based reference model; permits never exceed `guesses_within` under
  reboots, cuts and clock steps; `guesses_within` is exact for one bucket; overlapping permits; arbitrary bytes.
- `fuzz/fuzz_targets/decode_record.rs`: decoder, canonical encoding, restored throttle.

`every_single_byte_change_is_detected` runs 32,640 decodes; it may take a few seconds in a debug build.

## Change after authoring (coordinator, 2026-12-23)

The documentation recommended one bucket per interface and said that an attacker with a valid credential clears only
their own bucket. With several accounts behind one interface that is wrong: a login to one account clears the failures
against all others. README, crate and API documentation, design and specification now require one bucket per account or a
total limit, and `accounts_must_not_share_a_bucket` was added. No library logic changed.
