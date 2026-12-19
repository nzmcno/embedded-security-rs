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

## Static review (independent)

Reviewer: reviewer-08. Date: 2026-12-19. Method: read-only static review; nothing was compiled
or run. Validation remains **NOT_RUN**.

Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, docs and
notices. This covered imports and paths, integer widths, borrow patterns (`iter_mut().find` with
disjoint `self.stats` writes, `Option<Copy>` receivers through `&&mut`), const-fn bodies, `[None; N]`
repeat expressions (all element types are `Copy`), and slice APIs against MSRV 1.81
(`split_first_chunk`/`split_last_chunk`/`first_chunk` 1.77, `split_at_checked` 1.80,
`is_some_and` 1.70, `div_ceil` 1.73). Integration tests use only the public API (setting fields on
the `#[non_exhaustive]` `ObservationPolicy` from outside the crate is allowed). Also checked: no
panics on input, and every hand-derived expected value in the unit and integration tests
(recomputed byte counts, lengths, timeouts, storm windows and eviction order).

Protocol constants verified:
- CRC-16/MODBUS: reflected poly 0xA001, init 0xFFFF, no final XOR, check value 0x4B37 for
  `"123456789"`, residue 0x0000. The CRC goes on the wire low byte first
  (`to_le_bytes`/`from_le_bytes`).
- Application Protocol V1.1b3 quantity limits: FC1/2 1..=2000 (0x7D0), FC3/4 1..=125 (0x7D),
  FC15 1..=1968 (0x7B0), FC16 1..=123 (0x7B), FC23 read 1..=125 and write 1..=121 (0x79).
  Byte counts: ceil(qty/8) for coils, 2*qty for registers. PDU maximum 253. MBAP length 2..=254.
  RTU ADU 4..=256.

Fixes made:
- `src/validate.rs`: `FieldIssue` is the error type of `validate_request`/`validate_response`
  but did not implement `core::error::Error` (standards/api.md). Added the impl.

Open issues (not definite errors):
- `STATE_CHANGING_DIAGNOSTICS` leaves out FC 8 sub-function 0x0003 (Change ASCII Input
  Delimiter), which also changes device configuration. Decide whether to include it.
- The size estimates for `Observer`/`Findings` in the README are unmeasured. Confirm them with
  `size_of` during validation.

Confidence that it compiles (reviewer estimate, not a compilation result): high.

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Nothing was compiled or run.

- Resolved the reviewer-08 open item on `STATE_CHANGING_DIAGNOSTICS` (`src/validate.rs`). The full
  FC 8 sub-function table was re-read from the public Application Protocol V1.1b3 §6.8.1 (modbus.org
  PDF, pages 22-24): 0x00 Return Query Data, 0x01 Restart Communications Option, 0x02 Return
  Diagnostic Register, 0x03 Change ASCII Input Delimiter, 0x04 Force Listen Only Mode, 0x05..0x09
  reserved, 0x0A Clear Counters and Diagnostic Register, 0x0B..0x12 Return … Count, 0x13 reserved,
  0x14 Clear Overrun Counter and Flag, 0x15..0xFFFF reserved.
- State-changing set is now `[0x0001, 0x0003, 0x0004, 0x000A, 0x0014]` (restart, delimiter change,
  listen-only, clear counters, clear overrun). Read-only and reserved sub-functions are not flagged.
  This is a public type change (`[u16; 4]` → `[u16; 5]`) in an unpublished 0.1.0.
- New tests: `validate::tests::{state_changing_diagnostics_match_spec_table,
  read_only_and_reserved_diagnostics_not_listed, change_ascii_delimiter_sub_function_extracted}`
  and `tests/observe_tcp.rs::{diagnostics_change_ascii_delimiter_is_state_changing,
  every_state_changing_sub_function_is_reported, diagnostics_counter_reads_are_not_state_changing}`.
  Authored, not run.
