# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo run --example chunked_pcap
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --features embedded-io --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features
cd fuzz && cargo +nightly fuzz run pcap_reader -- -max_total_time=300
cd fuzz && cargo +nightly fuzz run meta_decode -- -max_total_time=120
```

Interoperability check (host, later): open the file produced by the example in
an independent reader (e.g. `tshark -r` or `capinfos`) and compare record
counts, lengths and timestamps.

## Hardware validation plan

- ESP32-S3: write promiscuous-mode metadata records and radiotap pcap chunks
  into a static buffer, flush over USB Serial/JTAG, validate on host.
- Measure `size_of` of `PcapWriter<SliceSink>`, `PcapReader`, stack depth of
  `write_record`, and throughput per record.

## Authored tests

- Unit: `linktype` (registry round trip, Other, private range, FCS bits,
  reserved bits), `time` (bounds, conversions, overflow), `header` (hand-derived
  LE/BE header bytes, round trips, truncation at every length, version, zero
  snaplen, reserved words ignored, record header bytes, µs truncation,
  sub-second ranges), `sink` (capacity, overflow, clear, redacting Debug),
  `writer` (header + record bytes, snaplen boundaries 0/1/max-1/max/max+1,
  original < captured, capacity atomicity, chunked streaming, resume, Debug),
  `reader` (empty, ordering, snaplen/limit boundaries, truncation at every cut,
  u32::MAX caplen, record limit 0/n-1/n, sub-second, fusing, summary counters),
  `meta` (hand-derived encoding, round trip, every rejection, buffer bounds).
- Integration (`tests/pcap_roundtrip.rs`): 4 header variants write→read, FCS
  field, hand-built big-endian BLE LL file, LE ns magic, sink error propagation,
  `&mut` sink, metadata from records; proptest: reader never panics, valid
  header + random tail, write→read round trip.
- Fuzz: `pcap_reader`, `meta_decode`.
