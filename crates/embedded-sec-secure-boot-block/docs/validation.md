# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --features sha2 --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_sector
cargo +1.81 check --features sha2
cd fuzz && cargo +nightly fuzz run parse_sector -- -max_total_time=600
```

## Hardware / real-artefact validation plan
- Sign a test application with a throw-away test key (`espsecure sign_data --version 2` or
  `espsign`) on a host; check that `SignatureSector::parse` reports slot 0 valid, that
  `image_digest()` equals the SHA-256 of the padded image content, and that `key_digest()`
  equals `espsecure digest_sbv2_public_key` output.
- Read the signature sector from a development board's flash (authorised device) and compare.

## Authored tests
- Unit: error display; CRC RevEng check value, empty input, all single-bit flips; block field offsets, length boundaries (0, 1215, 1216, 1217), check ordering, every CRC-range flip, reserved/padding reporting, Debug summary; sector valid/erased/invalid mix, independence of slots, length boundaries (3647, 3648, 4096, > 4096), dirty padding.
- `tests/parse.rs`: CRC KAT, image + appended sector, three blocks in order, every error variant, partially erased slot.
- `tests/properties.rs` (proptest): parsers never panic; single-byte corruption always rejected; mutation affects only the touched slot.
- `tests/key_digest.rs` (feature `sha2`): digest covers key material only; `find_key_digest` slot index.
- `fuzz/fuzz_targets/parse_sector.rs`: no panic + invariants on arbitrary bytes.
