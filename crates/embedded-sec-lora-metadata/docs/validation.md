# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check
cargo run --example analyze_uplink
cd fuzz && cargo +nightly fuzz run analyze -- -max_total_time=600
```

## Hardware validation plan

- No radio code here. On ESP32-S3: build for `xtensa-esp32s3-none-elf`, feed
  PHYPayloads received from an external SX126x module or a gateway feed over
  UART/Wi-Fi, measure stack use of `Analyzer::analyze` and
  `size_of::<Analyzer<64, 32, 8>>()`.
- Compare decoded fields with an independent decoder on synthetic messages
  (manually; do not copy code).

## Authored tests

- Unit tests: reader, error display, identifier redaction, MHDR/FCtrl bits,
  FPort classes, minimal/short data messages, rejoin lengths, MAC command table
  (all CIDs × directions, lengths, unknown/truncated/proprietary), FCnt
  classification incl. 16-bit rollover and gap, DevNonce window wrap, eviction,
  zero capacities, findings/command list capacity.
- `tests/messages.rs`: synthetic uplink fields, every prefix, join-request and
  join-accept lengths, every finding code end to end, 1.1 FOpts handling and
  NFCntDown/AFCntDown separation.
- `tests/never_panics.rs`: proptest "never panics" and boundedness.
- `fuzz/fuzz_targets/analyze.rs`: parser, MAC command iterator, analyzer.

## Static review (independent)

- Reviewer: reviewer-18. Date: 2026-12-19. Method: I read the code only. Nothing was compiled or run, and validation is still **NOT_RUN**.
- Files read: `Cargo.toml`, `src/{lib,error,reader,ids,phy,maccmd,tables,analyze}.rs`, `tests/{messages,never_panics}.rs`, `examples/analyze_uplink.rs`, `fuzz/`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.
- What I checked:
  - Compile issues: imports and re-exports, derives needed by `assert_eq!` and `[None; N]`, const-generic tables, and APIs available at MSRV 1.81 (`split_at_checked` is 1.80, let-else is 1.65).
  - Integration tests use only the public API.
  - No indexing that depends on input; arithmetic is checked or saturating.
  - Bit layouts against the brief:
    - MHDR: MType in bits 7..5, Major in bits 1..0.
    - FCtrl uplink: ADR bit 7, ADRACKReq bit 6, ACK bit 5, ClassB bit 4, FOptsLen bits 3..0.
    - FCtrl downlink: FPending bit 4.
  - Message lengths: join-request 23, join-accept 17 or 33, rejoin 19 or 24 octets.
  - The MAC command CID and length table against LoRaWAN 1.0.4 §5.
  - I recomputed by hand every test vector's length and offsets, and the FCnt delta and DevNonce window sequences.
- Fix made: `src/reader.rs`: `Reader::position` is now `#[cfg(test)]`. It is a `pub(crate)` item used only in unit tests, so the dead-code warning would fail the `clippy -D warnings` command listed above.
- Open issues (none blocking):
  - The proptest MSRV (1.88) is above the library's 1.81. This applies to the host-side tests only and is accepted by the standards.
  - The tests do not cover the 1.1 rejoin type 2, or a rejoin type that is not 0, 1 or 2.

## Follow-up (coordinator)

- Added `rejoin_type2_fields` and `rejoin_unknown_type` unit tests in
  `src/phy.rs` (hand-derived fixtures documented inline). Not compiled, not
  run. Validation: NOT_RUN.
