# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example analyze_frame
cd fuzz && cargo +nightly fuzz run analyze -- -max_total_time=600
```

Check MSRV with `cargo +1.81 check --all-features` (the optional `ieee802154`
bridge pulls `ccm`/`cipher`; their MSRV is unverified).

## Hardware validation plan

- No radio code here. On ESP32-S3: build for `xtensa-esp32s3-none-elf`, feed
  frames received over UART from an external 802.15.4 sniffer, measure stack
  use of `Analyzer::analyze` and `size_of::<Analyzer<32>>()`.
- Cross-check against synthetic captures replayed from a host; compare with an
  independent dissector manually (do not copy its code).

## Authored tests

- Unit tests in every module (`src/*.rs`): CRC known answers (catalogue check
  0x2189, hand-derived single-byte 0x1189, residue 0), PAN ID presence tables
  (2006 rules and 2015 Table 7-2), MIC lengths, header IE skipping limits,
  beacon/Zigbee beacon payload, NWK frame control bits and aux header, APS
  delivery modes/ack formats/extended header, counter table classification and
  LRU eviction, findings capacity.
- `tests/frames.rs`: synthetic multi-layer frames, FCS valid/mismatch, every
  prefix truncation, aux security header per key id mode, reserved code points,
  2015 seq suppression + IEs, NWK IEEE/multicast/source route.
- `tests/analyzer.rs`: every finding code end to end, counter regression and
  repetition, FCS mismatch disables tracking, capacity eviction.
- `tests/never_panics.rs`: proptest "never panics" and view-length invariants.
- `src/ieee802154_bridge.rs` (feature-gated): agreement on a simple data frame.
- `fuzz/fuzz_targets/analyze.rs`: all parsers and the analyzer.

## Static review (independent)

- Reviewer: reviewer-18. Date: 2026-12-19. Method: I read the code only. Nothing was compiled or run, and validation is still **NOT_RUN**.
- Files read: `Cargo.toml`, `src/{lib,error,reader,crc,address,mac,beacon,nwk,aps,counter,analyze,ieee802154_bridge}.rs`, `tests/{frames,analyzer,never_panics}.rs`, `examples/analyze_frame.rs`, `fuzz/`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.
- What I checked:
  - Compile issues: imports and re-exports, derives (`Copy` for `[None; N]`, `PartialEq`/`Debug` for `assert_eq!` on `Result<MacFrame, _>` and similar), the `frame!` macro's indexing, and APIs available at MSRV 1.81 (`split_at_checked` is 1.80, `first_chunk` is 1.77).
  - No panics on input.
  - Frame control bits 0..2, 3, 4, 5, 6, 10-11, 12-13 and 14-15.
  - PAN ID presence: the 2006 rules and every row of 802.15.4-2015 Table 7-2.
  - The header IE descriptor layout, and the CRC-16/KERMIT check value 0x2189 plus the hand-derived 0x1189.
  - The bit layouts for NWK, APS, beacon and Zigbee beacon payload.
  - I recomputed by hand every test vector's FC value, length and offset.
- Frame-control bits 8 and 9: the review brief gave bit 7 for sequence-number suppression and bit 8 for IE present. The code uses bit 8 (Sequence Number Suppression) and bit 9 (IE Present). This matches IEEE 802.15.4-2015 §7.2.2 and the `ieee802154` 0.6.1 source (`offset::SEQ_NO_SUPPRESS = 8`, `IE_PRESENT = 9`). The code is correct and was not changed; bit 7 is reserved.
- `ieee802154` bridge: I checked it against the docs.rs pages for `ieee802154` 0.6.1 (`mac` index, `Header`) and the 0.6.1 and `byte` 0.2.7 sources.
  - Confirmed: `impl TryRead<'_> for Header` with context `()`, the public fields `frame_type`, `frame_pending`, `ack_request`, `pan_id_compress`, `seq`, `destination`, `source` and `auxiliary_security_header`, `Address::{Short(PanId, ShortAddress), Extended(PanId, ExtendedAddress)}` with public tuple fields, and `FrameType` as a fieldless enum with explicit discriminants (so `as u8` is valid).
  - The bridge does not use `Frame`, `FrameContent` or `FooterMode`. That is deliberate: `Frame::try_read` in `FooterMode::Explicit` computes `bytes.len() - *offset - 2` unchecked, and it refuses secured frames. No mismatch found.
- Fixes made: none (no definite errors found).
- Open issues:
  - The MSRV of the bridge's transitive dependencies (`ccm` 0.4, `cipher` 0.3, `hash32` 0.2, `hash32-derive` 0.1) is unverified.
  - The 0BSD license of the bridge dependency still needs human acknowledgement.
