# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_label
cd fuzz && cargo +nightly fuzz run qr_parser -- -max_total_time=300
```

## Hardware validation plan

No hardware is needed for correctness. Later, with the operator's own development devices only:

1. Audit the codes of a device built from the Matter SDK examples and compare the decoded Vendor ID, Product ID, flow, discovery bits and discriminator with the SDK's own `chip-tool payload parse-setup-payload` output.
2. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.
3. Do not commit codes of real devices.

## Authored tests

- `src/base38.rs`: SDK vectors (two derived by hand), largest value per group size and one more, all byte values at all group sizes, the whole alphabet, error offsets, invalid group lengths.
- `src/verhoeff.rs`: four table walks written out in comments, exactly one valid check digit, all single-digit errors and adjacent swaps in a 21-digit code, both tables re-derived from the group law, invalid values.
- `src/passcode.rs`: the invalid list and its neighbours, range limits, SDK default, redaction.
- `src/qr.rs`: SDK vectors decoded by hand including the passcode, four concatenated payloads, boundary values of every field with all neighbours clear and all set.
- `src/manual.rs`: SDK vectors decoded by hand, boundary values.
- `src/audit.rs`: capacity 0 and 1, severity order, default policy.
- `src/error.rs`: message and code.
- `tests/decoding.rs`: public getters, TLV framing, every decoding error, length limits, iterator behaviour, separators.
- `tests/findings.rs`: every finding code triggered and not triggered, both policies, all Vendor ID range limits, every discovery and padding bit, payload index.
- `tests/redaction.rs`: collects all `Debug` and `Display` output for intact, damaged and truncated codes and searches it for the passcode in decimal, hexadecimal, octal, binary and byte form, for its two halves, and for the code texts.
- `tests/properties.rs`: no panic on arbitrary and near-valid text, QR and manual round trips, every single-digit error detected.
- `fuzz/fuzz_targets/qr_parser.rs`: raw text, and valid Base-38 built from arbitrary bytes with result checks.
