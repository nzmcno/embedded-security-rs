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

## Static review (independent)

Reviewer: reviewer-17. Date: 2026-12-19. Method: reading only; nothing was compiled or executed (Validation stays NOT_RUN).

Checked:
- Every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`.
- DER walker: low-tag-number only (`tag & 0x1F == 0x1F` rejected), short/long form lengths, `0x80` indefinite rejected, ≤ 4 length octets (covers reserved `0xFF`), leading-zero and `< 0x80` long-form rejected as non-minimal, `split_at_checked` for content and `get(..total)` for raw. No recursion; nesting walked with explicit nested `Reader`s; every loop consumes input and is capped by a `MAX_*` constant.
- OID content octets recomputed by hand (X.690 §8.19): rsaEncryption `2A 86 48 86 F7 0D 01 01 01`, sha256WithRSA `…01 01 0B`, id-RSASSA-PSS `…01 01 0A`, id-ecPublicKey `2A 86 48 CE 3D 02 01`, prime256v1 `2A 86 48 CE 3D 03 01 07`, P-384/P-521/secp256k1 `2B 81 04 00 22/23/0A`, dsa-with-sha1 `2A 86 48 CE 38 04 03`, Ed25519/Ed448 `2B 65 70/71`, CN `55 04 03`, keyUsage `55 1D 0F`, SAN `55 1D 11`, basicConstraints `55 1D 13`, EKU `55 1D 25`, anyEKU `55 1D 25 00`, id-kp-* `2B 06 01 05 05 07 03 0x`. All correct.
- UTCTime pivot (50–99 → 19xx, 00–49 → 20xx), GeneralizedTime (`YYYYMMDDHHMMSSZ`, no fractions), days-from-civil (re-traced: 1970-01-01 → 0; March-based month index `(m + 9) % 12` matches Hinnant). Recomputed 946_684_800 (2000), −631_152_000 (1950), 2_524_607_999 (2049-12-31T23:59:59), 1_735_689_600 (2025), 1_767_225_600 (2026), 2_524_608_000 (2050).
- `sha2` 0.10.9 API against local registry source: `pub use digest::{self, Digest}`, `Sha256` type alias, `Digest::digest(impl AsRef<[u8]>)`, `GenericArray::as_slice`; `default-features = false` keeps it no_std. 0.11.x declares rust-version 1.88 locally, so the 0.10 pin is correct.
- MSRV 1.81 APIs used: `split_at_checked` (1.80), `is_some_and` (1.70), let-else (1.65), `core::error::Error` (1.81).
- Test vectors recomputed: RSA modulus bits (16/1/0), keyUsage bit mapping (`0x86` → bits 0,5,6; `0x00 0x80` → bit 8; leaf `0xA0` → bits 0,2), SAN length `0x17`, EKU length `0x0A`, RSA-2048/1024 SPKI builder, long-CN name size (< 128).

Fixes made: none (no definite error found).

Open issues (non-blocking):
- BER leniencies (non-`0xFF` TRUE, redundant INTEGER sign octet) are documented but not reported.
- Transitive `sha2` dependencies' MSRV (`cpufeatures`, `generic-array`, `block-buffer`, `crypto-common`) not re-verified.
- Possible clippy style lints (for example `manual_min` in `BoundedBytes::from_slice`) under `-D warnings`; not compile errors.

Compile confidence (estimate, not a compilation result): high.
