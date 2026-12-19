# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example summarize
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
# MSRV
cargo +1.81 test --all-features
# Fuzzing (nightly, from this package directory)
cargo +nightly fuzz run parse_blocks -- -max_total_time=600
```

Interoperability checks to perform later (host, synthetic data only):

- Open the output of `cargo run --example summarize` (after adding a file
  dump in a host-only harness) in Wireshark/`tshark -r` and `capinfos`.
- Parse synthetic pcapng files produced by `dumpcap`/`editcap` (big- and
  little-endian sections, multiple IDBs, NRB/ISB/DSB) and compare block
  counts and timestamps with `tshark -T fields -e frame.time_epoch`.

## Hardware validation plan

- ESP32-S3 (`xtensa-esp32s3-none-elf`), board to be determined: build a
  firmware that writes SHB/IDB/EPB for synthetic frames into a static
  buffer and streams them over USB Serial/JTAG or UART; verify on host with
  `tshark`.
- Measure `size_of::<StreamParser<8>>()`, stack high-water mark of
  `parse_next` and code size (`cargo size`/`nm`) with `opt-level = "s"`.
- Feed a recorded synthetic file through `StreamParser` in 1..64 octet
  chunks from a UART receive buffer; confirm identical results to the host.

## Authored tests

| Location | Covers |
|---|---|
| `src/error.rs` | Display strings for every variant |
| `src/endian.rs` | magic detection, both byte orders, `pad4` boundaries, TLV split, cursor bounds |
| `src/options.rs` | empty/endofopt/missing endofopt, unknown codes, endofopt length, data after endofopt, truncation, custom option minimum, count limit 0/n-1/n, big endian, Debug redaction |
| `src/nrb.rs` | end only, IPv4 names + options, EUI-48, unknown types, malformed records, limits, Debug redaction |
| `src/time.rs` | `if_tsresol` byte round trip for all 256 values, decimal/binary conversion, truncation, overflow, offsets (+/-, extremes) |
| `src/blocks.rs` | block type codes, secrets types, DSB non-retention + Debug, DSB overflow, SPB snaplen rules, IDB option length errors, BE `if_tsoffset`, unknown body redaction |
| `src/parser.rs` | `NeedMore` 8→12→28 progression, state unchanged on error, limits builders, zero-capacity table |
| `src/writer.rs` | SHB/IDB known-answer bytes (hand-derived), buffer boundaries (needed-1/needed), EPB padding 0/1/3/4/5, argument checks |
| `tests/roundtrip.rs` | writer→reader (ns, default µs, binary resolution), multi-IDB + ISB, full section with every block type in LE and BE, BE SHB known answer, section reset/byte-order switch, Debug redaction |
| `tests/malformed.rs` | missing SHB, bad magic, versions, section lengths, short SHB, bad trailing length, unaligned/short lengths, minimal 12-octet block, absurd length, `max_block_len` boundaries, truncation positions, undefined interfaces (EPB/ISB/SPB), captured length overflow, table capacity, option and NRB errors, DSB overflow, trailing garbage, wrong byte order, unknown blocks |
| `tests/streaming.rs` | byte-at-a-time and chunked feeding equals slice reader (LE/BE), `NeedMore(total)` values, multi-block buffers, repeatable errors |
| `tests/properties.rs` | proptest never-panic (slice, stream, after valid prefix, mutated valid blocks), writer/reader round trip |
| `fuzz/fuzz_targets/parse_blocks.rs` | libFuzzer: slice reader + incremental parser invariants |
