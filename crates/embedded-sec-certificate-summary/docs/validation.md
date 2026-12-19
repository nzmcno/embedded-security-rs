# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --features fingerprint
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features fingerprint --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_certificate -- -max_total_time=600
```

Also check: `core::mem::size_of::<CertificateSummary>()` against the ~1.9 KiB estimate; MSRV 1.81 build (`cargo +1.81 check`).

## Hardware validation plan

Pure data crate; no peripherals. On an ESP32-S3 board: parse a synthetic certificate held in flash, record stack high-water mark during `parse_certificate` (expected: summary size plus a few hundred bytes), and the time per certificate.

## Authored tests

- `src/der.rs`: length forms (short, long, indefinite, non-minimal, too large, truncated), reader tag checks, unsigned INTEGER bounds (0, 255, i64::MAX, u64::MAX, 9-byte overflow, negative), BOOLEAN and BIT STRING validation.
- `src/time.rs`: epoch, 2000-01-01, UTCTime 1950/2049 pivot, leap days (2000, 2023, 2024, 2100), malformed forms, fractional seconds.
- `src/bounded.rs`: capacity 0 / exact / overflow, redacting Debug, invalid UTF-8.
- `src/oid.rs`, `src/summary.rs`, `src/parse.rs`: classification, SAN capacity, key-usage bit mapping, basicConstraints forms, EKU, SAN types, RSA modulus bit lengths.
- `tests/parse.rs`: full synthetic RSA leaf, EC P-256, unknown curve, Ed25519, RSA-1024, v1, unknown/invalid version, self-issued CA, GeneralizedTime, invalid time, algorithm mismatch, unknown OIDs, duplicate SAN, unknown critical extension, SAN overflow, long CN, extension limit (max and max+1), every truncation prefix, trailing data, length errors, Debug redaction, fingerprint (feature-gated).
- `tests/never_panics.rs`: proptest arbitrary bytes, single-byte mutation, truncation + garbage.
- `fuzz/fuzz_targets/parse_certificate.rs`: no-panic plus bound invariants.
