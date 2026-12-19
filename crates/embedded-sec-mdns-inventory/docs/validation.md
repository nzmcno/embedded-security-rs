# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inventory
cd fuzz && cargo +nightly fuzz run parse_and_observe -- -max_total_time=600
```

## Hardware validation plan

- Measure `size_of::<Inventory<16>>()` and stack use of `observe` on ESP32-S3.
- Feed recorded *synthetic* announcements over the Wi-Fi station interface
  (receive-only socket bound to 224.0.0.251:5353) on an isolated lab network.
- Confirm no allocation (`--no-default-features`, no global allocator).

## Authored tests

- `src/name.rs`: pointer following, self/forward/own-run and mutual-loop pointers, 16 vs 17 jumps,
  255 vs 256 octet names, reserved label types, truncation, escaping, redaction,
  `NameBuf` capacity.
- `src/message.rs`: hand-encoded compressed PTR response, every truncation,
  RDATA overrun, header flags, type round trip, huge counts.
- `src/txt.rs`: RFC 6763 §6 key/value rules, malformed TXT, key validity,
  redacted Debug, FNV-1a known answers.
- `src/inventory.rs`: local-scope rules, PTR owner classification, service-type
  derivation, bounded addresses, saturating expiry.
- `src/policy.rs`, `src/finding.rs`, `src/error.rs`: builders, watchlist, Display.
- `tests/inventory.rs`: full announcement, record order, expiry, goodbye with and
  without grace, re-announcement, conflicting SRV, target change, watchlist,
  malformed TXT, non-local names, oversize threshold, opcode/rcode, queries,
  capacity exhaustion and reuse, enumeration, subtypes, over-capacity names,
  address goodbye, redaction.
- `tests/parse.rs`: sections and bits, TXT, unknown type, bad fixed lengths,
  trailing bytes, compression loop, oversized message; proptest never-panic.
- `fuzz/fuzz_targets/parse_and_observe.rs`.
