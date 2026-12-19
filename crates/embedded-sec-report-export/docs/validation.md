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

## Static review (independent)

- Reviewer: reviewer-15. Date: 2026-12-19. Static reading only. No cargo, rustc, tests or examples were run, so Validation stays **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, plus `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES. Areas covered:
  - Imports, and the MSRV of the APIs used: `split_at_mut_checked` (1.80), let-else, inline format arguments, `core::error::Error` (1.81).
  - Closure captures of `self.out` in `TableWriter::{header,row,row_display}` and `JsonWriter::io`. These are edition-2021 disjoint captures of an immediately invoked temporary closure, with no conflict with the later `self.check`.
  - `&[&dyn Display]` coercions in the doc test, unit tests, integration tests and example. The expected-type hint coerces each array element. Integer literals fall back to `i32`.
  - `format_args!`: the crate has no uses. `debug_struct` only receives plain references.
  - Array-repeat initialisers (`Kind`/`u64` are `Copy`).
  - `finish` ownership and lifetimes (`CborEncoder::finish -> &'a [u8]`).
  - Integration tests use only the public API.
- Known answers recomputed by hand against RFC 8949 Appendix A. All match:
  - Integers: 0, 1, 10, 23, 24, 25, 100, 1000, 1000000, 1000000000000, 2^64-1, -1, -10, -100, -1000.
  - Simple values: false, true, null, undefined.
  - Strings: "", "a", "IETF", "\"\\", "ü", "水", h'', h'01020304'.
  - Arrays and maps: [], [1,2,3], [1,[2,3],[4,5]], [1..25], {}, {1:2,3:4}, {"a":1,"b":[2,3]}, ["a",{"b":"c"}].
  - Also: the hand-derived i64::MIN/MAX heads, every expected table string (spacing counted character by character), and the JSON outputs.
- Fixes made: none. No definite error was found.
- Open issues:
  - `tests/properties.rs` uses `any::<String>()`. proptest generates this from the `\PC*` regex, so control characters are probably not exercised there. The deterministic unit tests cover them.
  - The `serde_json` licence is UNVERIFIED at an exact version (dev-only).

## Follow-up (coordinator)

- `tests/properties.rs`: string strategies now include control, DEL, NEL,
  quote, backslash and bidi-override characters (reviewer-15 open item).
  Not compiled, not run. Validation: NOT_RUN.
