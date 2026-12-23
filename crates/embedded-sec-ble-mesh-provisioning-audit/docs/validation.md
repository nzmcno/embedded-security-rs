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
- `tests/parse.rs`: 14 types at lengths 1 to 80, padding bits, unknown types, withheld PDUs, errors without contents,
  records, senders.
- `tests/exchange.rs`: complete exchanges, each PDU removed, swapped and repeated, verdicts, identical and repeated
  values, offer against choice, certificates, severities with an OOB public key, reserved and prohibited values,
  failures, earlier unprotected attempts, anomalies, records, beacon, output without withheld octets.
- `tests/properties.rs`: arbitrary octets, arbitrary sequences, complete exchanges with arbitrary offer and choice.
- `fuzz/fuzz_targets/provisioning_session.rs`: records with direction and length, then `assess`.

The octet search in `no_withheld_octet_in_any_output` looks for decimal numbers only; `Debug` prints integers that way.

## Static review (independent)

2026-12-23, reviewer-55, reading only. Nothing was compiled or run. Full list: `../../reports/reviewer-55.md`.

Compared with the text of Mesh Protocol v1.1 (3.10.2, 3.11.3, 3.11.4, 5.4.1 to 5.5.1, 8.7, 8.13), Tables 3.1, 3.2 and
8.1 and sections 3.1 to 3.8, 7.5 and 9.4 of the Mesh Security Overview v1.0, CERT/CC VU#799380, and the cited lines of
Zephyr and ESP-IDF. Table numbers, field layouts, lengths, error codes, record IDs and CVE numbers agree. No compile
error was found.

Fixed:

- An earlier unprotected attempt, even a completed one, showed only as "not covered" (Low). New finding
  `MESH-EARLIER-NOT-PROTECTED` (with test).
- `MESH-NOT-OFFERED` for an OOB public key although a certificate was announced (with test).
- With an OOB public key, a static, short or undefined OOB value was Medium, but no OOB value at all was Low. Now all
  are Low (with test).
- README: application keys were missing in the advice; a static value used with the old algorithm can be known to an
  attacker; what to do if 40 bits are out of reach; joined recordings; what wrongly cut PDUs can show; copies in memory.
- `static_oob_vouched`: now also asks that the value was never used with the old algorithm and a key in band.
- Documents: PDU type values come from the Assigned Numbers; Zephyr's device compares public keys only with an OOB key.

Open:

- Two recordings that fit together without a gap cannot be told apart. Documented.
- The session does not itself notice that a static value was used with the old algorithm before. Policy and README only.
- The Assigned Numbers and v1.1.1 were not read.
