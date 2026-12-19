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
