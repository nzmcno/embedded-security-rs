# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_type2_area
cd fuzz && cargo +nightly fuzz run assess_message -- -max_total_time=600
cd fuzz && cargo +nightly fuzz run type2_tlv -- -max_total_time=600
```

## Hardware validation plan

The library needs no hardware. End-to-end checks on an ESP32-S3 require an
external NFC front end (e.g. an ISO/IEC 14443 Type A reader IC on SPI/I2C) and
synthetic, self-written test tags. Measure: stack use of `assess_message` with
`Findings<16>`, code size, and time per message on the target.

## Authored tests

- Unit tests: `src/record.rs` (header flags, short/long records, truncation at
  every prefix, payload limit boundaries, redacted Debug), `src/message.rs`
  (MB/ME rules, trailing bytes, TNF rules, chunk rules, record limit
  boundaries, iterator fusing), `src/rtd.rs` (Text UTF-8/UTF-16, language
  boundary 63, reserved bit, URI prefix boundaries 0x23/0x24, Smart Poster
  summary/malformed fields/size), `src/tlv.rs` (TLV kinds, 3-octet length,
  reserved length, truncation, control TLV decoding, tag round trip),
  `src/uri.rs` (scheme classes, IP literals, userinfo), `src/policy.rs`
  (sink capacity/drops, essence parsing, defaults).
- Integration: `tests/assess.rs` (every finding family through the public API,
  Type 2 area → findings), `tests/robustness.rs` (proptest: no panics, bounds,
  single-record round trip).
- Fuzz: `fuzz/fuzz_targets/assess_message.rs`, `fuzz/fuzz_targets/type2_tlv.rs`.
