# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example inspect_report_descriptor
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features   # MSRV
cd fuzz && cargo +nightly fuzz run inspect_descriptor -- -max_total_time=300
```

Before relying on the known-answer test, re-check `tests/fixtures/mod.rs::BOOT_KEYBOARD`
byte-for-byte against HID 1.11 Appendix E.6 (and the Appendix B.1 layout).

## Hardware validation plan

- Build for `xtensa-esp32s3-none-elf`, measure stack of `inspect::<8, 4, 16>`
  (estimate ~300 B + summary + sink).
- With an ESP32-S3 in USB host role (board-specific wiring/VBUS to be
  verified), fetch the report descriptor of an authorized test keyboard and
  mouse and compare results with a host build on the same bytes.

## Authored tests

- Unit tests: `src/item.rs` (prefix decoding, size code 3, sign extension,
  reserved tags, truncation, long items), `src/usage.rs`, `src/report.rs`,
  `src/finding.rs`, `src/inspect.rs` (Push/Pop restore, overflowed push
  matching, logical maximum interpretation), `src/error.rs`.
- Integration tests: `tests/inspect.rs` — known answers for the HID 1.11
  boot keyboard, a synthetic mouse and a synthetic multi-report descriptor
  (hand-derived bit totals in comments), plus every finding kind, boundary
  thresholds and capacity exhaustion (including zero capacities).
- Property tests: `tests/never_panics.rs`.
- Fuzz target: `fuzz/fuzz_targets/inspect_descriptor.rs`.

## Static review (independent)

- Reviewer: reviewer-20. Date: 2026-12-19. Method: reading only; nothing was
  compiled or executed. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus
  `Cargo.toml`, README, `docs/`, notices. Compile-level review (imports,
  integer widths, const fn bodies, const-generic array initializers, borrow
  patterns in `Interpreter`, `let`-`else`, MSRV 1.81 APIs: `div_ceil` 1.73,
  `is_some_and` 1.70, `core::error::Error` 1.81), panic paths (all input
  indexing via `get`/slice patterns, checked/saturating arithmetic, bounded
  loops, no recursion), API standards (non_exhaustive `Error` with Display +
  `core::error::Error`, `Reserved(u8)` tag variants), and test intent.
- HID 1.11 bit layout re-derived: bSize bits 1..0 (0/1/2/4 bytes), bType bits
  3..2, bTag bits 7..4, long item 0xFE/bDataSize/bLongItemTag; Main, Global
  and Local tag values all match §6.2.2.4–§6.2.2.8.
- `tests/fixtures/mod.rs::BOOT_KEYBOARD` compared byte-for-byte against the
  HID 1.11 PDF (usb.org `hid1_11.pdf`, Appendix E.6, page 69): identical, 63
  bytes, matching `wDescriptorLength` 0x3F in Appendix E.4. Expected totals
  (32 items, 7 main items, 64 input bits, 8 output bits) recomputed by hand:
  correct. `MOUSE` is byte-for-byte HID 1.11 Appendix E.10 (50 bytes,
  `wItemLength` 0x32); its comment and `THIRD_PARTY_NOTICES.md` now say so.
  `MULTI_REPORT` offsets, length (85), item count (42) and bit totals
  (56/16/504) recomputed: correct.
- Fixes: intra-doc links `[`inspect`]` in `src/lib.rs` and `src/error.rs`
  were ambiguous between the private `inspect` module and the `inspect`
  function (rustdoc warning under `cargo doc`); changed to `inspect()`.
  `tests/inspect.rs::tokenizer_offsets_strictly_increase`: `last` annotated
  as `Option<usize>` (defensive; inference should already succeed).
  Fixture provenance comments corrected as above.
- Definite compile errors found: none.
- Open issues: none blocking. `proptest` with `default-features = false,
  features = ["std"]` is assumed to provide `proptest!`, `any`,
  `collection::vec` (not verified against the resolved version).
