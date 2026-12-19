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
  (3, 5, 6, 8, 9, 31) against RFC 9327 and public ntpd documentation.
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

## Static review (independent)

- Reviewer: reviewer-21. Date: 2026-12-19. Method: reading only; nothing was
  compiled, run or tested.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`,
  `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES. Looked for compile
  errors at MSRV 1.81 (`first_chunk`, let-else, `is_some_and`, trait-object
  sink, Copy bindings in matches, `Vec == [T; N]` assertions), panics on
  input, API standards and whether the tests assert what they claim.
- Re-derived by hand: header field decoding of the byte-commented fixture;
  every offset/delay test (0.25 s / 1.5 s known answer, era-rollover
  variant, negative delay -0.5 s with offset 0.25 s, 65-bit saturating
  delay); Unix/era conversions (epoch, era 1 = 2 085 978 496, era -1,
  1950/1970/2036 references, late era-0 timestamp); short format
  (1.5 s, 66/65536 s = 1007 µs, root distance 1001 ms); trailer
  classification and the 16-field walk bound; integration test findings.
- Checked against sources: mode 6 opcodes against RFC 9327 §2 Table 1
  (0 reserved, 1 read status, 2 read variables, 3 write variables, 4 read
  clock variables, 5 write clock variables, 6 set trap, 7 trap response,
  8 runtime configuration, 9 export configuration to file, 10 retrieve
  remote address stats, 11 retrieve ordered list, 12 request nonce, 31 unset
  trap). Mode 7 `REQ_MON_GETLIST` = 20 and `REQ_MON_GETLIST_1` = 42,
  `IMPL_XNTPD` = 3, and the mode 7 header bit layout checked against the
  public ntpd `include/ntp_request.h` (constants only; no code copied).
- Fix: `ControlHeader::is_write_like` was missing opcode 31 (unset trap
  address/port, a state-changing request). Added 31, rewrote the doc comment
  with the RFC 9327 opcode names (9 is "export configuration to file", not
  "save configuration") and added the unit test
  `write_like_opcodes_match_rfc9327` covering opcodes 0..=31.
- No compile errors found. Open (not definite errors): `ZeroTransmitTimestamp`
  is also reported for mode 1/2/3/5 packets, while the README table says
  "in a server response"; `NtpPolicy`/`Report` are not `Hash` (not
  required).
