# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example assess
cd fuzz && cargo +nightly fuzz run parse_and_assess -- -max_total_time=600
```

## Cross-checks to perform

- Compare offset/delay and Unix conversion against an independent
  implementation (e.g. `sntpc` or `ntp-proto` in a host test harness) for
  random exchanges and for timestamps around the 2036 era rollover.
- Confirm mode 7 request codes 20/42 and mode 6 write-like opcodes
  (3, 5, 6, 8, 9) against RFC 9327 and public ntpd documentation.
- Decode RFC 7822 examples and NTS (RFC 8915) packets with extension fields.

## Hardware validation plan

- Measure `size_of::<NtpMessage<'_>>()` and stack use of `assess` on ESP32-S3
  and ESP32-C3 (no 128-bit hardware; check `i128` code size).
- Feed packets from a lab-only NTP server on an isolated network; confirm no
  transmission by this crate.

## Authored tests

- `src/time.rs`: part accessors, Unix conversion KATs (epoch, era 1, era -1),
  near-reference era selection incl. 2036 rollover and saturation, short
  format, signed conversions, offset/delay hand-derived KAT, era-rollover
  exchange, saturating delay.
- `src/packet.rs`: every header field of a byte-commented response,
  truncation boundaries per mode, leap/mode bits, kiss codes and non-ASCII
  refids, MAC/crypto-NAK/malformed trailers, extension field + MAC,
  malformed extension lengths, bounded walk, mode 7 monlist and mode 6
  decoding, redacted Debug.
- `src/analyze.rs`: severity, Display, policy builders.
- `tests/ntp.rs`: clean exchange, offset threshold boundary, origin mismatch,
  KoD (genuine and spoofed), stratum 0/1/15/16/200, LI=3, zero timestamps,
  client packets, versions and mode 0, root distance boundary, negative
  delay, era rollover, malformed trailer, mode 7 monlist request/response,
  mode 6 write request; proptests for never-panic and delay definition.
- `fuzz/fuzz_targets/parse_and_assess.rs`.
