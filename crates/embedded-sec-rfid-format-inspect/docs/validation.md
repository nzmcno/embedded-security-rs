# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inventory_record
cd fuzz && cargo +nightly fuzz run parse_ats -- -max_total_time=600
cd fuzz && cargo +nightly fuzz run assess -- -max_total_time=600
```

## Hardware validation plan

No hardware is needed for the library. End-to-end validation on ESP32-S3
requires an external ISO/IEC 14443 Type A reader front end and the owner's own
test cards; record ATQA/SAK/UID/ATS byte order as reported by the reader and
compare with `Atqa::from_u16` / `from_wire`. Measure code size and stack use
of `assess` with `Findings<16>`. Never use third-party cards.

## Authored tests

- Unit: `src/atqa_sak.rs` (UID size codes, wire order, anti-collision bit
  count, RFU bits, SAK bits), `src/uid.rs` (lengths 0..11, kinds, final-level
  byte, redaction, BCC hand-derived, from_slice, assembly for 1/2/3 levels,
  missing CT, counts 0/4), `src/ats.rs` (FSC table boundaries, full ATS,
  TL-only defaults, historical/trailing, malformed, TA1 rates, FWT/SFGT
  hand-derived, TC1 RFU), `src/family.rs` (every SAK mapping, legacy flag),
  `src/assess.rs` (sink capacity, empty observation, redacting Debug,
  heuristic flags).
- Integration: `tests/assess.rs` (each finding family, clean Type 2 and
  layer-4 cases, no UID leakage), `tests/robustness.rs` (proptest: ATS TL
  accounting, UID length acceptance, cascade assembly length, assess never
  panics).
- Fuzz: `fuzz/fuzz_targets/parse_ats.rs`, `fuzz/fuzz_targets/assess.rs`.
