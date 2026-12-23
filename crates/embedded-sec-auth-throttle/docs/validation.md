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

`Permit` has a `compile_fail,E0277` doc test. Only a nightly toolchain compares the error code, so run
`cargo +nightly test --doc` once to see that it fails for the missing `Clone` and for no other reason. Check also that `Throttle<0>` and `Throttle<9>` do not build; the assertion only fires when code is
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

## Static review (independent)

Reviewer: reviewer-41, 2026-12-23. By reading only; nothing was compiled or run.

Checked: every file in `src/`, `tests/`, `examples/` and `fuzz/`, the manifests and the documentation; borrows, integer
limits and MSRV 1.81; the proptest 1.12.0 macros for use in a `no_std` crate; the record layout, CRC parameters and
canonical decoding; all test values and README numbers, recalculated by hand; SP 800-63B-4 sections 3.1.3, 3.2.2 and
3.2.10 and EN 303 645 provision 5.1-5 against their published texts. The coordinator's change above is correct but was
incomplete, see the third point.

No compile error and no error in the library logic was found. The reference model in `tests/properties.rs` shares no
code with the crate. Corrected:

1. "Uptime going backwards never shortens a wait" was wrong. An outdated reading followed by a correct one ends the wait
   early, although no reading is ahead of real time. The invariant now has the right condition, and the documentation
   asks for a fresh reading at every call.
2. After a recovery, a power cut between the two slot writes could bring an older valid state back, also in the
   example. The write order is now specified and used in the example.
3. The advice to add a bucket for unknown user names led to a permanent lockout of all accounts with the default limits,
   because nobody can clear that bucket. The documentation now asks for a global policy without lockout.
4. Not stated before: `LOCAL_PIN` in eight buckets allows 80 guesses at one PIN; `LongestDelay` with a single slot never
   reaches a lockout; a total limit locks every account; the slot must not change after a failed write.
5. The `compile_fail` test names its error code. About 22 years of flash life are about 23.

Tests added: `an_outdated_uptime_reading_ends_the_wait_early`, `a_bucket_without_successes_fills_the_global_lockout`,
`a_recovery_replaces_the_readable_slot_first`, `one_pin_in_several_buckets_needs_the_same_global_lockout`, and two
assertions in `default_limits_with_several_buckets`.

Open: outdated readings are excluded by documentation only (see the open questions in `docs/design.md`). Two slots with
the same sequence number and different content are possible only after saturation; the first one is used then. The CRC
values of torn records in the tests were not calculated. `libfuzzer-sys` was not checked against its source.
