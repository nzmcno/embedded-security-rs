# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect
cd fuzz && cargo +nightly fuzz run parse_message -- -max_total_time=300
```

## Hardware validation plan

- Build for `xtensa-esp32s3-none-elf`; record `.text`/`.rodata` size and the
  stack high-water mark of `Message::parse` + `evaluate` on a 1472-byte
  datagram and a 128-varbind message.
- Feed synthetic datagrams from a host over UART/USB-serial (no live network
  targets); compare findings with host results.
- Measure `matches_any` timing for equal-length matching vs non-matching
  candidates (expect no content-dependent difference).

## Authored tests

- `src/ber.rs`: short/long lengths, indefinite, >4 length octets, high tag,
  truncation, INTEGER known values from X.690 two's complement, minimality,
  overflow, unsigned decoding, reader depth/expect/finish.
- `src/oid.rs`: sysDescr.0 known answer, multi-octet arc (32473), `2.100`,
  `u32::MAX` arc, invalid encodings, arc-limit boundaries (9 ok / 8 fail),
  buffer exactly-fitting / one-short / empty, digit formatting.
- `src/varbind.rs`: every value kind, value errors, varbind limit + fuse,
  trailing element, empty list.
- `src/pdu.rs`, `src/message.rs`, `src/community.rs`, `src/analysis.rs`,
  `src/tally.rs`: mapping tables, flag levels, engine-ID formats, redacted
  Debug, constant-time matcher behaviour, findings capacity, severities.
- `tests/messages.rs`: hand-derived 40-byte v2c vector (derivation in comment)
  cross-checked against the test encoder; v1 Set/Trap, v2c GetBulk/Response
  with all value types, limits, v3 discovery/authPriv/non-USM/invalid flags,
  every truncation.
- `tests/findings.rs`: each finding, suppression via policy, Display/Debug never
  contain the community, tally distribution.
- `tests/properties.rs` (proptest): arbitrary bytes never panic; mutated valid
  message; TLV length accounting; INTEGER/unsigned/OID round trips.
- `fuzz/fuzz_targets/parse_message.rs`: no panic, TLV accounting, validated
  varbinds iterate without error, dotted OID always fits 1536 bytes.
