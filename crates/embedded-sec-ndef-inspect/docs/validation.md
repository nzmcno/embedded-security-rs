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

## Static review (independent)

- Reviewer: reviewer-11. Date: 2026-12-19. Method: reading only; nothing was
  compiled, formatted, tested or executed. Validation stays **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus
  `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`. Compile-level
  items: imports, slice/byte-string patterns on `&[u8]` scrutinees, MSRV 1.81
  APIs (`split_first_chunk`/`first_chunk` 1.77, `split_at_checked` 1.80,
  `trim_ascii` 1.80, `is_some_and` 1.70, let-else), `[None; N]` in `const fn`
  (needs `Option<Finding>: Copy`, satisfied), derives required by
  `assert_eq!` on `Result<Record|SmartPoster|Tlv, Error>`, `Ctx` lifetimes and
  borrows, `#[non_exhaustive]` field mutation / variant construction from
  integration tests (allowed), proptest strategies, fuzz harnesses, ignored
  doc tests. Input-derived indexing / arithmetic: none unchecked in library
  paths. Bit layouts checked against the NDEF header (MB 0x80, ME 0x40,
  CF 0x20, SR 0x10, IL 0x08, TNF 0x07), TNF values 0–7, URI prefix table
  0x00–0x23 (all 36 entries), Type 2 TLV tags (0x00, 0x01, 0x02, 0x03, 0xFD,
  0xFE) and the `0xFF hi lo` length form (0xFFFF rejected).
- Hand re-derivations: every fixture in `tests/assess.rs` and the unit tests
  (record lengths, chunk sequences, UTF-16 cases, TLV offsets,
  `byte_address` 160 and 491 535, URI lengths, finding sets and counts).
- Fixes: `src/tlv.rs` `ControlTlv` docs and a test comment said the Lock
  Control page-control high nibble is "bytes locked per lock bit"; per the
  Type 2 Tag specification it is the base-2 exponent. Doc/comment only.
- Open: none blocking. Notes: Type 2 3-octet length values below 0xFF are
  accepted (lenient); Lock Control `size = 0` meaning 256 bits is not
  interpreted (raw accessor only).
- Compile confidence (estimate, not a compilation result): high.

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- `src/tlv.rs`: `ControlTlv::size_units()` (raw 0 → 256) and `ControlTlv::lock_bytes()`
  (`ceil(size_units / 8)`, `u16::div_ceil`, const since Rust 1.73); `Tlv::has_non_minimal_length()`
  (3-octet length below 0xFF; observation, not an error).
- Tests: `tlv::tests::control_tlv_size_zero_means_256` (0→256/32, 16→2, 1→1, 8→1, 9→2, 255→32),
  `tlv::tests::non_minimal_three_octet_length_is_reported_not_rejected` (0x0003, 0x0000, 1-octet,
  boundary 0x00FE vs 0x00FF); proptest invariant in `tests/robustness.rs`.
- Resolves both notes above (size 0 not interpreted; lenient 3-octet length now observable).
