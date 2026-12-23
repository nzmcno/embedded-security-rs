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
cargo run --example assess_provisioning
cd fuzz && cargo +nightly fuzz run provisioning_session -- -max_total_time=300
```

## Hardware validation plan

Only with the operator's own devices:

1. Provision an own ESP32-S3 test node with an own provisioner, once for each method both support, and once with a wrong
   OOB value. Log the provisioning PDUs with their direction.
2. Compare `Summary` with the configuration of node and provisioner.
3. Measure `size_of::<ProvisioningSession>()`, `size_of::<Summary>()`, `size_of::<Finding>()` and the stack use of
   `assess` on `xtensa-esp32s3-none-elf`; correct the README.
4. Do not commit recordings. They hold a device UUID, public keys and encrypted network keys.

## Authored tests

- `src/value.rs`: round trips for all 256 values, bit fields, estimates for sizes 1 to 8 against a hand derivation, no
  estimate outside, record IDs.
- `src/beacon.rs`: both lengths and all others up to 27, other beacon types, service data, bit coverage, `Debug`.
- `src/pdu.rs`, `src/session.rs`, `src/protection.rs`, `src/policy.rs`, `src/assess.rs`, `src/error.rs`: field order,
  step sets, clearing of held values, verdicts from Start alone, defaults, empty session, capacity 0, messages.
- `tests/parse.rs`: 14 types at lengths 1 to 80, padding bits, unknown types, withheld PDUs, records, senders.
- `tests/exchange.rs`: complete exchanges, each PDU removed, swapped and repeated, verdicts, identical and repeated
  values, offer against choice, reserved and prohibited values, failures, anomalies, records, beacon, output without
  withheld octets.
- `tests/properties.rs`: arbitrary octets, arbitrary sequences, complete exchanges with arbitrary offer and choice.
- `fuzz/fuzz_targets/provisioning_session.rs`: records with direction and length, then `assess`.

The octet search in `no_withheld_octet_in_any_output` looks for decimal numbers only; `Debug` prints integers that way.
