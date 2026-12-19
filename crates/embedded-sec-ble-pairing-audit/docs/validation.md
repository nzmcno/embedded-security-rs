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
cargo run --example assess_exchange
cd fuzz && cargo +nightly fuzz run smp_session -- -max_total_time=300
```

## Hardware validation plan

No hardware is needed for correctness (pure analysis). Later, with the
operator's own devices only:

1. Pair two own test devices (e.g. an ESP32-S3 peripheral built with a known
   IO capability configuration and a host central) for each IO capability
   combination the stacks allow, capture SMP with an authorized sniffer or
   the host's HCI log, export the L2CAP CID 0x0006 payloads with direction,
   and compare `PairingSummary` against the stacks' own reported pairing
   method and security level.
2. Measure `size_of::<PairingSession>()`, `size_of::<PairingSummary>()`,
   `size_of::<Finding>()` and stack use of `assess` on
   `xtensa-esp32s3-none-elf`; update README estimates.
3. Do not commit captures (they contain identifiers and key material); derive
   synthetic fixtures from them by hand if needed.

## Authored tests

- `src/pdu.rs`: code/field round trips for all 256 values, withheld set, AuthReq and Key Distribution bits, Pairing Request decode, short PDUs, errors, withheld/reserved, accessors for all codes, Display names.
- `src/model.rs`: method negotiation, key size validity (0, 6, 7, 16, 17, 255), level classification, reserved IO capability, Table 2.6 and Table 2.7 (all 16 OOB/MITM combinations each), reserved OOB flag, OOB authentication resolution.
- `src/session.rs`: empty session, SC Numeric Comparison Level 4 with CTKD, min key size, failure + restart, direction anomalies, withheld key kinds, SC PDU in legacy / before exchange, Security Request tracking and rejection, keypress, malformed bytes, anomaly bits.
- `src/assess.rs`: strong pairing no findings, legacy Just Works codes, Just Works allowed, MITM not achievable, key size findings, capacity 0, Display.
- `src/policy.rs`, `src/error.rs`: defaults/builders, Display.
- `tests/association_tables.rs`: all 25 IO capability pairs × {legacy, SC} against a cell-by-cell transcription of Table 2.8, directly and end-to-end via PDUs (levels, key authentication, MITM-not-achievable); no-MITM → Just Works for all pairs; one-sided OOB legacy vs SC; reserved IO capability.
- `tests/parse_pdu.rs`: truncation at every length for every defined code, trailing data, exact lengths, reserved codes, key-bearing PDUs expose kind + length only (exhaustive destructuring, Debug check, size bound), Pairing Response fields, reserved field values, all failure reasons, keypress types, Security Request, error Display.
- `tests/public_api.rs`: full SC exchange with withheld phases, key sizes 6/7/15/16/17/17+17, policy-dependent severities, legacy Passkey Entry, OOB legacy/SC with and without assumption, no bonding, every failure reason 0x00–0x11, failure after exchange, Security Request ignored/not met, CTKD with/without CT2 and legacy, key distribution exceeding request / undeclared / LTK in SC, keypress negotiated/unnegotiated, reserved bits per field, anomalies, capacity 1, incomplete exchange, Display.
- `tests/proptest_never_panics.rs`: arbitrary bytes, arbitrary directional PDU sequences with arbitrary policies, structured exchanges with spec invariants.
- `fuzz/fuzz_targets/smp_session.rs`: length-prefixed directional records → session → assess.
