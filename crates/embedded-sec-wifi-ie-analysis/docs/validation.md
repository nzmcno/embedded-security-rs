# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cd crates/embedded-sec-wifi-ie-analysis
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features   # MSRV check
cargo run --example validate_region
cd fuzz && cargo +nightly fuzz run validate_ies -- -max_total_time=300
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record `.text`/`.rodata` contribution and `size_of::<Report<16>>()`.
2. On an ESP32-S3 in promiscuous receive mode (authorized lab network only), pass Beacon IE regions to `validate_with` from the receive path; measure worst-case cycles for a 2304-octet body and stack high-water mark.
3. Confirm no findings on known-good synthetic beacons transmitted by a lab AP under the operator's control.

## Authored tests

- `src/element_id.rs`: round trip of all 256 IDs / ext IDs, named values, singleton classification, length rules, Display.
- `src/elements.rs`: empty input, zero-length element, offsets, dangling octet, length past end, 255-octet body, element limit at 0 / max-1 / max, extension and vendor accessors, OUI Display, redacting Debug, size_hint bound.
- `src/validate.rs`: clean region, missing mandatory (and disabling it), SSID 32/33, hidden SSID, DSSS channel 0/1/14/15/255, wrong DSSS length, duplicate singleton vs repeatable vendor, duplicate ext singleton vs unknown ext, missing extension ID, advisory ordering (and disabling it), unknown IDs, truncation, budget exhaustion at limit and limit-1, report capacity overflow (N=2, N=0), streaming sink, Display.
- `tests/validation.rs`: synthetic beacon walk, vendor/extension details, truncation at every cut point, iterator error values, budget 256 vs 257, HT/VHT fixed lengths, Display.
- `tests/properties.rs` (proptest): iterator never panics and stays in bounds, validation counters consistent and equal between `validate` and `validate_with`, well-formed regions always complete.
- `fuzz/fuzz_targets/validate_ies.rs`: no panic, offset/coverage invariants, finding-count invariant.
