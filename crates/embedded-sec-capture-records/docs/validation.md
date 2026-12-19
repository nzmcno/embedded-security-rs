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

## Static review (independent)

- Reviewer: reviewer-07. Date: 2026-12-19. Method: static reading only; nothing
  was compiled, run, tested or fuzzed. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`,
  README, docs, THIRD_PARTY_NOTICES. Imports and paths, const-fn bodies (only
  const-callable operations, no drop glue), integer widths, `?` conversions
  (`WriteError<S::Error>` inferred through the reflexive `From`), borrow scopes
  in tests, trait bounds needed by `unwrap`/`unwrap_err`/`assert_eq!`,
  `#[non_exhaustive]` use from integration tests (field reads only), MSRV 1.81
  APIs (let-else, `is_some_and`, `finish_non_exhaustive`, `core::error::Error`),
  panic freedom on input paths (all variable offsets via `get`/`array_at`/
  checked arithmetic), and hand derivations (LE/BE headers, record header,
  metadata encoding, LinkType FCS bits, timestamp splits).
- `embedded-io` 0.6.1 API checked on docs.rs: `Write: ErrorType`, required
  `write(&mut self, &[u8]) -> Result<usize, Self::Error>` and `flush`, provided
  `write_all` panics on `Ok(0)` (hence the own loop); `ErrorType::Error:
  embedded_io::Error`, which has `Debug` as supertrait, so
  `EmbeddedIoSinkError<W::Error>: Debug` holds.
- Test literals `file_with(&[(.., &[0xAA, 0xBB]), (.., &[])])` in
  `src/reader.rs`: the parameter type `&[(u32, u32, u32, u32, &[u8])]` is
  propagated into the array elements and tuple fields, so each `&[u8; N]` is
  coerced to `&[u8]` individually; judged to compile, not changed.
- Fixes:
  1. `src/sink.rs`: `EmbeddedIoSink` derived `Debug`, which prints the wrapped
     writer (for `&mut [u8]` that is the packet buffer), contrary to the
     redacting-Debug rule. Replaced by a manual impl printing
     `EmbeddedIoSink { .. }` (also drops the `W: Debug` requirement).
  2. `src/sink.rs`: added a feature-gated unit test with a mock 0.6 writer:
     short writes are looped, a writer error maps to `Io`, `Ok(0)` maps to
     `WriteZero`, empty input succeeds, Debug is redacted.
- Open (not changed): `LinkType::Other(v)` for a named value (e.g. `Other(1)`)
  is not equal to the named variant although it encodes identically; reader
  strictness on reserved LinkType bits may reject some real files (documented).

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- `src/linktype.rs`: manual `PartialEq`/`Eq`/`Hash` for `LinkType` by registry value; new
  `LinkType::canonical()`; unit tests `decoding_is_canonical`,
  `hand_built_other_equals_named_variant` (uses `BuildHasher::hash_one`, Rust 1.71, test host only).
- `tests/pcap_roundtrip.rs`: `hand_built_other_with_listed_value_is_canonical_after_round_trip`.
- Resolves the open item "`LinkType::Other(1) != LinkType::Ethernet`" above.
