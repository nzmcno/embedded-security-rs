# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example check_light_bulb
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
```

There is no fuzz target: the crate parses no bytes. Its small text checks (prefixes, URLs, timestamps) are covered by
unit and property tests.

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure the size of `Ace` and `MudFile`, and the worst-case time and stack
use of `evaluate` with 64 lists of 256 entries.

## Authored tests

- `src/`: prefixes at /0, /1, /31, /32, /127, /128 and invalid text; URLs and timestamps, valid and invalid; port operators
  at their boundaries; YANG names; family and protocol conflicts; list lookup; every limit at max and max + 1; address
  checks and `Debug` redaction of flows; class equivalence and tables; the conjunction table; open questions.
- `tests/evaluation.rs`: a file with the structure of RFC 8520 section 9; `direction-initiated` in both directions and
  unknown; every abstraction and DNS names as member, non-member and unknown, for accept and drop entries; networks and
  ports by direction; hidden ports, protocol and ICMP type; first match; the DNS and NTP defaults; unusable and unsupported
  entries; missing and ambiguous lists; version; limits; the signature caveat.
- `tests/analysis.rs`: every finding, and files without findings.
- `tests/properties.rs`: agreement with an independent two-valued reference model if all facts are known; definite outcomes
  checked against the model for every completion of the hidden facts; arbitrary text and numbers; URL authorities; prefix
  containment.

`Debug` of `Flow` omits addresses; reproduce a failing property case from the persisted proptest seed.
