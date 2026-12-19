# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example analyze_payload
cd fuzz && cargo +nightly fuzz run ad_parser -- -max_total_time=600
```

## Hardware validation plan

- Feed HCI LE (Extended) Advertising Report `Data` fields from an ESP32-S3
  receive-only observer (own test devices only) into `analyze`; compare with a
  host-side decoder on the same synthetic beacons.
- Measure `size_of::<Finding>()`, `size_of::<Summary>()` and stack high-water
  mark on `xtensa-esp32s3-none-elf`.

## Authored tests

- `src/ad_type.rs`: round trip of all 256 octets, Unknown mapping, UUID widths, OOB set.
- `src/iter.rs`: empty, zero terminator, two structures, length 1, truncated, overrun, non-zero padding, length 0xFF, Debug redaction, size_hint bound.
- `src/data.rs`: every decoded type, UUID list remainders (16/32/128), UTF-8 errors, wrong lengths, base UUID expansion, Debug redaction.
- `src/beacon.rs`: iBeacon exact/near-miss/other Apple type/other company; Eddystone UID (with/without RFU, non-zero RFU), URL (min/max), TLM plain/encrypted/unknown version, EID, unknown frame, empty frame.
- `src/analysis.rs`: legacy 31/32 boundary, duplicate Flags, reserved bits, capacity exhaustion (N=1, N=0), OOB High, name preference, malformed stop, Eddystone UUID not listed, extended cap, Display.
- `tests/public_api.rs`: end-to-end iBeacon, Eddystone-URL, near miss, UUID remainder, invalid UTF-8, padding, truncation, extended boundaries (0, 1, 31, 1649, 1650, 1651).
- `tests/proptest_never_panics.rs`: arbitrary input never panics; iterator bounds; AdType round trip.
- `fuzz/fuzz_targets/ad_parser.rs`: iterator, decode, classify and analyze on arbitrary input.
