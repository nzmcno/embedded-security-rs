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

## Static review (independent)

- Reviewer: reviewer-19. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/` (incl. `tests/common/mod.rs`), `examples/`, `fuzz/`, `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES, CHANGELOG.
- MSRV 1.81 APIs: `split_at_checked` (1.80), `first_chunk` (1.77), `is_some_and` (1.70), let-else, `core::error::Error` (1.81). Const fns (`ParseOptions::with_known_default_communities` consumes a `Copy` value, `Findings::new` `[None; 8]` of a `Copy` type, `VarBindList::empty`) are const-legal.
- BER: definite lengths only, `0x80` rejected, long form ≤ 4 octets (`0xFF` → `LengthTooLong`), `u32` accumulation cannot overflow with ≤ 4 octets, `split_at_checked` for content; INTEGER minimality (X.690 §8.3.2, first nine bits) and ≤ 8 octets (≤ 9 with leading `0x00` for unsigned); no input-reachable panic, shift/or arithmetic cannot overflow.
- OID: first sub-identifier → (0|1|2, rest) per `40*x+y`; base-128 decode uses `checked_mul(128)`/`checked_add`; leading `0x80` rejected; `2^32` overflows, `u32::MAX` accepted; arc count limit (9 ok / 8 fail) recomputed.
- PDU tags `0xA0..=0xA8` mapped, `0xA9..=0xBE` → `Unknown`; v3 `msgFlags` auth `0x01` / priv `0x02` / reportable `0x04`, priv without auth → `PrivWithoutAuth` finding; msgFlags must be exactly one octet.
- `subtle` 2.6.1 (local registry source): `impl ConstantTimeEq for [T]` returns `Choice::from(0)` when lengths differ; `matches_any` relies on exactly that (different-length candidates are non-matches) and OR-s all candidates without early exit; `BitOrAssign for Choice`, `From<u8> for Choice`, `From<Choice> for bool` exist; method resolution `(&&[u8]).ct_eq(&[u8])` reaches the `[u8]` impl.
- Hand-derived 40-byte v2c GetRequest re-verified byte by byte (lengths 0x0C/0x0E/0x19/0x26, "public" = 70 75 62 6C 69 63, OID 2B 06 01 02 01 01 01 00) and against the test encoder output (`encode_i64(1)` = `01`, `encode_i64(0)` = `00`).
- Recomputed: every integration expectation (findings lists, v3 levels/mismatch, tally distribution 7/1, NoSuchName 2, non-zero total 4), engine ID PEN 32473 = 0x7ED9, multi-octet arc `81 FD 59`, `2.100` = `81 34`.
- Fixes: none needed (0 definite errors found).
- Open (non-blocking): `const ...: &[&[u8]] = &[b"public", b"private"]` relies on element coercion from the annotated type (expected to compile); README `Findings` size is an estimate.
