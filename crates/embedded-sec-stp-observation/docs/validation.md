# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example watch_segment
cargo +1.81 check --no-default-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run observe_stp -- -max_total_time=600
```

proptest 1.12.0 asks for Rust 1.88, so run the tests with a newer toolchain than the MSRV check.

## Assumptions to confirm

- `evaluate` borrows one bridge entry, one tree entry and a counter of `self` at the same time. This relies on disjoint
  field borrows inside one method.
- Constants of type `BridgeId` as patterns in `matches!` rely on derived `PartialEq` and `Eq`.
- RAM estimates in the README.
- The offset of the PVST+ VLAN record (36) and the finding counts per event in the README.

## Authored tests

- Unit tests in `src/`: BPDU fields, every truncated length of a configuration BPDU, length limits of RST and MST,
  version 3 length, missing records, port roles, redaction, deviations, timers and vectors at their limits, baseline
  matching, output buffer, waiting periods, slot choice.
- `tests/framing.rs`: each encapsulation and wrong variants of it, tags, truncation, 64 MSTI records, PVST+ VLAN sources.
- `tests/monitor.rs`: findings with counterexamples, all counts of the event table in the README,
  suppression and its end, full tables, dropped findings, silence, clock going backwards.
- `tests/properties.rs`: no panic, table bounds, unique keys, at most 12 findings per frame.
- `fuzz/fuzz_targets/observe_stp.rs`.

The event counts are tested with invented BPDU sequences, not with recordings of real switches.

## Hardware validation plan

ESP32-S3 with an external Ethernet controller, on a lab segment that you own. First check that frames to
01:80:C2:00:00:00 and 01:00:0C:CC:CC:CD reach the code. Then record the findings while you reboot a switch, unplug the
root and change a priority in the switch configuration. Compare the result with the switch log and with the README.
