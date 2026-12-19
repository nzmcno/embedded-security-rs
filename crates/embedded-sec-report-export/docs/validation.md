# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example finding_report
cargo +1.81 check --no-default-features   # MSRV check of the library (dev-deps excluded)
```

## Hardware validation plan
- Measure flash size impact of `core::fmt` integer formatting on ESP32-S3.
- Emit JSON Lines over USB Serial/JTAG and UART; confirm no output corruption under back-pressure (sink returning `fmt::Error`).
- Measure stack high-water mark of `JsonWriter::<_, 8>` and `CborEncoder::<'_, 8>` use.

## Authored tests
- `src/*.rs` unit tests: error display, hex digits, `SliceWriter` atomicity, JSON escaping/misuse/depth/poisoning/Debug redaction, CBOR head boundaries/atomic BufferFull/nesting/depth/overflow/i64 extremes, table widths/alignment/sanitising/poisoning.
- `tests/json.rs`: nested documents, empty containers, hex, every misuse, JSON Lines into a fixed buffer, serde_json parse check, sink exhaustion at every buffer length.
- `tests/cbor_rfc8949.rs`: RFC 8949 Appendix A known answers (integers, simple values, strings, arrays, maps), sequences, atomicity at every buffer length.
- `tests/text.rs`: table layout, cell-count mismatch, max width 255, sink overflow.
- `tests/properties.rs` (proptest): JSON string round trip via serde_json, random call sequences never yield invalid JSON, CBOR integer heads minimal and decodable, CBOR text length prefix, table line width bound.
- No fuzz target: the crate encodes, it does not parse untrusted bytes; property tests cover arbitrary strings and call sequences.
