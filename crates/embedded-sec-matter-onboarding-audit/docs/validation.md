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
- `src/verhoeff.rs`: four table walks written out in comments, exactly one valid check digit, all single-digit errors and adjacent swaps in a 21-digit code, the multiplication table re-derived from the group law, the permutation rows from row 1, invalid values.
- `src/passcode.rs`: the invalid list and its neighbours, range limits, SDK default, redaction.
- `src/qr.rs`: SDK vectors decoded by hand including the passcode, four concatenated payloads, boundary values of every field with all neighbours clear and all set.
- `src/manual.rs`: SDK vectors decoded by hand, boundary values.
- `src/audit.rs`: capacity 0 and 1, severity order, default policy.
- `src/error.rs`: message and code.
- `tests/decoding.rs`: public getters, TLV framing, every decoding error, length limits, iterator behaviour, separators.
- `tests/findings.rs`: every finding code triggered and not triggered, both policies, all Vendor ID range limits, every discovery and padding bit, payload index.
- `tests/redaction.rs`: collects all `Debug` and `Display` output for intact, damaged and truncated codes and searches it for the passcode in decimal, hexadecimal, octal, binary and byte form, for its two halves, and for the code texts, also as byte lists.
- `tests/properties.rs`: no panic on arbitrary and near-valid text, QR and manual round trips, every single-digit error detected.
- `fuzz/fuzz_targets/qr_parser.rs`: raw text, and valid Base-38 built from arbitrary bytes with result checks.

## Static review (independent)

Reviewer: reviewer-32. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**.

Checked:

- Every source, test, example, fuzz and documentation file, for compile errors, input-reachable panics and public-API use in tests.
- Packed structure, manual code digits and Base-38 groups against connectedhomeip v1.6.1.0 (`SetupPayload.h:39-46,50-68`, `QRCodeSetupPayloadParser.cpp:43-65,333-380`, `ManualSetupPayloadParser.cpp:97-199`, `Base38.h:32-35`, `Base38Decode.cpp:98-159`) and Matter Core 1.0 Tables 34 to 40.
- Both Verhoeff tables entry by entry against the D5 group law and `Verhoeff10.cpp:31-37`; all four table walks, the QR vectors and the manual code vectors recomputed by hand. The Base-38 "Hello World!" vector was only compared with the SDK test.
- Every public output for passcode information. No route recovers it.

Fixes:

- `tests/redaction.rs`: a derived `Debug` on `QrPayloads` would print the remaining code text as a list of byte values, which the tests did not search for. They now search for byte lists of the code text, the packed payload and the manual code digits.
- Documentation: the Vendor ID range 0xFFF5–0xFFFF is not "unallocated" by an explicit rule of §2.5.2; the permutation table is not derived from the group law; two passcode checks together narrow a listed passcode to one of two or ten.

Open:

- For a QR version other than 0, getters and `Debug` returned the fields at their version 0 positions, where a future layout could hold passcode bits. Changed after the review, see below.
- Redaction tests cannot see a leak of a single digit or character.

## Change after the review (coordinator, 2026-12-23)

`parse_qr` and `parse_qr_payloads` reject a payload version other than 0 with `Error::UnsupportedQrVersion` (`MOB-E-QR-VERSION`), as the manual code parser already did. `QrPayload::version`, `FindingKind::QrVersionUnsupported` and `MOB-QR-VERSION` are gone. Unit, integration and property tests and the fuzz target were adapted. Independently reviewed afterwards, see below; nothing was compiled or executed.

## Review of the change after the review (reviewer-38, 2026-12-23)

Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**. No error found, no code changed.

- No reference to the removed items is left outside this file and the changelog.
- The version is the lowest three bits of the first byte, as in connectedhomeip v1.6.1.0 (`SetupPayload.h`, `QRCodeSetupPayloadParser.cpp`, `readBits`).
- The error has no fields. It tells only that one of these three bits is set; the passcode starts at bit 57. The decoded bytes are dropped with the stack frame (not zeroized, a documented limitation).
- Order of errors: Base-38 errors and `QrPayloadTooShort` come before the version check, so a short payload of another version is reported as too short.
- At most nine findings per payload still holds; `tests/findings.rs` was recounted.
