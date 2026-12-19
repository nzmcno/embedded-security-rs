# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example audit_descriptors
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features   # MSRV
cd fuzz && cargo +nightly fuzz run audit_descriptors -- -max_total_time=300
```

## Hardware validation plan

- Build for `xtensa-esp32s3-none-elf` and measure stack use of
  `audit_configuration::<16>` (estimate ~200 B + sink).
- On an ESP32-S3 board whose USB-OTG port is wired for host role (board-
  specific; verify connector, VBUS power and the host driver in use), read
  descriptors from an authorized test device and compare the audit output
  with the same bytes audited on a host build.
- USB Serial/JTAG is a separate peripheral and is not relevant to this crate.

## Authored tests

- Unit tests: `src/descriptor.rs` (iterator, type codes, views), `src/views.rs`
  (field decoding, truncation at every length), `src/rules.rs` (packet size,
  interval, MPS0 and BCD boundaries), `src/class.rs`, `src/policy.rs`,
  `src/finding.rs` (sink capacity, ordering, Display), `src/audit.rs`.
- Integration tests: `tests/device.rs`, `tests/configuration.rs`,
  `tests/policy.rs` with commented synthetic fixtures in `tests/fixtures/mod.rs`.
- Property tests: `tests/never_panics.rs` (iterator progress bound, audits on
  arbitrary bytes and on random bodies behind a valid header).
- Fuzz target: `fuzz/fuzz_targets/audit_descriptors.rs`.

## Static review (independent)

- Reviewer: reviewer-20. Date: 2026-12-19. Method: reading only; nothing was
  compiled or executed. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus
  `Cargo.toml`, README, `docs/`, notices. Compile-level review (imports,
  `use` of enum variants inside functions, const fn bodies, implicit
  reborrows of `&mut Findings<N>` fields, `let`-`else`, `match` on `*slot`
  with assignment in the arm, MSRV 1.81 APIs: `slice::first_chunk` 1.77,
  `is_some_and` 1.70, `bool::then_some` 1.62, `core::error::Error` 1.81),
  external-crate use of `#[non_exhaustive]` types in `tests/` (field
  assignment and variant patterns are allowed), panic paths (input indexing
  only through `get`/`first_chunk`; fixed-array constant indices; checked
  shifts bounded to 0..=31), and test intent.
- Spec values re-checked against USB 2.0 chapter 9 / §5: descriptor types and
  lengths (device 18/0x01, configuration 9/0x02 with LE `wTotalLength`,
  interface 9/0x04, endpoint 7/0x05, IAD 8/0x0B, string 0x03, BOS 5/0x0F);
  endpoint address bit 7 / bits 3..0 and `bmAttributes` bits 1..0;
  `wMaxPacketSize` rules (control LS 8, FS 8/16/32/64, HS 64; bulk FS
  8/16/32/64, HS 512; interrupt LS ≤ 8, FS ≤ 64, HS ≤ 1024 with
  additional-transaction minimums 513/683; isochronous FS ≤ 1023, HS ≤ 1024);
  `bInterval` (FS/LS interrupt 1..=255, HS interrupt and all isochronous
  1..=16); class codes (HID 0x03 boot keyboard 1/1, MSC 0x08, CDC 0x02/0x0A,
  DFU 0xFE/0x01). All match.
- Every fixture length and `wTotalLength` recomputed (34, 57, 86, 27, 32, 50
  bytes), and every byte offset used by tests/ (e.g. `blob[29]` endpoint
  address, `blob[52]`, `blob[22..=23]`, `CDC_HID_CONFIG[11..=12]`) checked
  against the fixture layout; expected findings and summary counts traced
  through `audit_configuration` by hand: consistent.
- Fixes: `tests/configuration.rs`: `last_offset` annotated as
  `Option<usize>` (defensive; inference should already succeed).
- Definite compile errors found: none.
- Open issues: none blocking. `proptest` default-features-off assumption as
  in other crates. USB 3.x rules (companion descriptors, BOS requirement)
  remain unchecked, as already listed in `docs/design.md`.
